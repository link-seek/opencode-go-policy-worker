/**
 * opencode-go-policy-worker — streaming LLM redaction gateway on Cloudflare Workers.
 *
 * Same contract as the k8s opencode-go-policy gateway, plus:
 *   - Rust regex engine compiled to WASM (12 rules, one combined pass)
 *   - request bodies streamed through a sliding-window redactor
 *     (peak memory stays flat regardless of body size)
 *   - responses (incl. SSE) pass through with reversible restore:
 *       outbound secret -> sentinel \x00M<n>\x00 (Rust) -> token §n§ (here)
 *       inbound  token §n§ -> original secret (here)
 *     so the upstream never sees the real secret, but the client still
 *     gets it back in the model's answer / tool calls.
 *   - POST /bench — self-measures redaction CPU on the real edge runtime
 */

import engineModule from "../engine.wasm"
import bundledRules from "../rules.txt"

interface EngineExports {
  memory: WebAssembly.Memory
  engine_init(ptr: number, len: number): number
  engine_window(): number
  engine_reset(): void
  redact_all(ptr: number, len: number, outPtr: number, outCap: number): number
  redact_chunk(ptr: number, len: number, isLast: number, outPtr: number, outCap: number): number
  match_count(): number
  match_text_ptr(i: number): number
  match_text_len(i: number): number
  walloc(len: number): number
  wfree(ptr: number, len: number): void
}

const instance = new WebAssembly.Instance(engineModule as WebAssembly.Module)
const ex = instance.exports as unknown as EngineExports

let engineReady = false
let rulesCache: { text: string; at: number } | null = null
const RULES_TTL_MS = 5 * 60 * 1000

async function loadRules(env: Env): Promise<string> {
  if (env.RULES_URL) {
    const cached = rulesCache
    if (cached && Date.now() - cached.at < RULES_TTL_MS) return cached.text
    const resp = await fetch(env.RULES_URL)
    if (resp.ok) {
      const text = await resp.text()
      rulesCache = { text, at: Date.now() }
      return text
    }
  }
  return bundledRules
}

async function ensureEngine(env: Env): Promise<number> {
  if (!engineReady) {
    const rules = await loadRules(env)
    const bytes = new TextEncoder().encode(rules)
    const ptr = ex.walloc(bytes.length)
    new Uint8Array(ex.memory.buffer).set(bytes, ptr)
    const window = ex.engine_init(ptr, bytes.length)
    ex.wfree(ptr, bytes.length)
    if (!window) throw new Error("engine_init failed: bad rules")
    engineReady = true
  }
  return ex.engine_window()
}

// ---------- reversible token helpers ----------

const TOKEN_OPEN = "§"
const TOKEN_CLOSE = "§"
const SENTINEL_RE = /\x00M(\d+)\x00/g

function intoWasm(bytes: Uint8Array): number {
  const ptr = ex.walloc(bytes.length)
  new Uint8Array(ex.memory.buffer).set(bytes, ptr)
  return ptr
}

function redactAll(input: Uint8Array): Uint8Array {
  ex.engine_reset()
  const inPtr = intoWasm(input)
  const cap = input.length + 65536
  const outPtr = ex.walloc(cap)
  const n = ex.redact_all(inPtr, input.length, outPtr, cap)
  if (n < 0) throw new Error(`redact_all error ${n}`)
  const out = new Uint8Array(ex.memory.buffer, outPtr, n).slice()
  ex.wfree(inPtr, input.length)
  ex.wfree(outPtr, cap)
  return out
}

function redactChunk(chunk: Uint8Array, isLast: number): Uint8Array {
  const inPtr = intoWasm(chunk)
  const cap = chunk.length + 65536
  const outPtr = ex.walloc(cap)
  const n = ex.redact_chunk(inPtr, chunk.length, isLast, outPtr, cap)
  if (n < 0) throw new Error(`redact_chunk error ${n}`)
  const out = new Uint8Array(ex.memory.buffer, outPtr, n).slice()
  ex.wfree(inPtr, chunk.length)
  ex.wfree(outPtr, cap)
  return out
}

// Replace \x00M<n>\x00 sentinels with §n§ tokens, recording the mapping.
// Carries up to 16 bytes across chunks for split sentinels.
function makeSubstitutor(mapping: Map<string, string>) {
  let carry = new Uint8Array(0)
  return {
    process(chunk: Uint8Array): Uint8Array {
      const merged = new Uint8Array(carry.length + chunk.length)
      merged.set(carry)
      merged.set(chunk, carry.length)
      // hold back last 16 bytes in case a sentinel is split
      const hold = Math.min(16, merged.length)
      const processable = merged.subarray(0, merged.length - hold)
      const held = merged.subarray(merged.length - hold)
      const text = new TextDecoder("latin1").decode(processable)
      const replaced = text.replace(SENTINEL_RE, (_m, idx) => {
        const i = Number(idx)
        const ptr = ex.match_text_ptr(i)
        const len = ex.match_text_len(i)
        const secret = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr, len))
        const token = `${TOKEN_OPEN}${i}${TOKEN_CLOSE}`
        mapping.set(token, secret)
        return token
      })
      const out = new TextEncoder().encode(replaced)
      const result = new Uint8Array(out.length + held.length)
      result.set(out)
      result.set(held, out.length)
      carry = held.slice()
      return result
    },
    flush(): Uint8Array {
      const text = new TextDecoder("latin1").decode(carry)
      const replaced = text.replace(SENTINEL_RE, (_m, idx) => {
        const i = Number(idx)
        const ptr = ex.match_text_ptr(i)
        const len = ex.match_text_len(i)
        const secret = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr, len))
        const token = `${TOKEN_OPEN}${i}${TOKEN_CLOSE}`
        mapping.set(token, secret)
        return token
      })
      carry = new Uint8Array(0)
      return new TextEncoder().encode(replaced)
    }
  }
}

// Restore §n§ tokens back to secrets in a byte stream (SSE). Carry for splits.
function makeRestorer(mapping: Map<string, string>) {
  const tokenRe = new RegExp(`${TOKEN_OPEN}(\\d+)${TOKEN_CLOSE}`, "g")
  let carry = new Uint8Array(0)
  return {
    process(chunk: Uint8Array): Uint8Array {
      const merged = new Uint8Array(carry.length + chunk.length)
      merged.set(carry)
      merged.set(chunk, carry.length)
      const hold = Math.min(16, merged.length)
      const processable = merged.subarray(0, merged.length - hold)
      const held = merged.subarray(merged.length - hold)
      const text = new TextDecoder().decode(processable)
      const restored = text.replace(tokenRe, (_m, idx) => mapping.get(`${TOKEN_OPEN}${idx}${TOKEN_CLOSE}`) ?? _m)
      const out = new TextEncoder().encode(restored)
      const result = new Uint8Array(out.length + held.length)
      result.set(out)
      result.set(held, out.length)
      carry = held.slice()
      return result
    },
    flush(): Uint8Array {
      const text = new TextDecoder().decode(carry)
      const restored = text.replace(tokenRe, (_m, idx) => mapping.get(`${TOKEN_OPEN}${idx}${TOKEN_CLOSE}`) ?? _m)
      carry = new Uint8Array(0)
      return new TextEncoder().encode(restored)
    }
  }
}

function authorized(request: Request, env: Env): boolean {
  // open mode by default; mirrors the k8s deployment
  if (!env.GATEWAY_TOKEN) return true
  const expected = `Bearer ${env.GATEWAY_TOKEN}`
  return request.headers.get("authorization") === expected
}

interface Env {
  UPSTREAM_BASE?: string
  RULES_URL?: string
  GATEWAY_TOKEN?: string
  MAX_BODY_BYTES?: string
}

const FORWARD_DROP = [
  "cf-connecting-ip", "cf-connecting-ipv6", "cf-ipcountry", "cf-pseudo-ipv4",
  "true-client-ip", "x-real-ip", "x-client-ip", "x-forwarded-for",
  "x-forwarded-host", "x-forwarded-proto", "forwarded",
  "cf-ray", "cf-visitor", "cf-worker", "cf-ew-via", "cf-request-id", "cdn-loop",
  "cookie", "referer",
]

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)

    if (url.pathname === "/health/liveliness") {
      return new Response("ok", { status: 200 })
    }

    if (!env.UPSTREAM_BASE) {
      return new Response("UPSTREAM_BASE not configured", { status: 500 })
    }

    // ensure engine + reset per-request state (carry + match table)
    await ensureEngine(env)
    ex.engine_reset()

    const mapping = new Map<string, string>()
    const substitutor = makeSubstitutor(mapping)

    // /bench: measure redaction CPU on the real edge runtime
    if (url.pathname === "/bench" && request.method === "POST") {
      const input = new Uint8Array(await request.arrayBuffer())
      const t0 = performance.now()
      const out = redactAll(input)
      const cpuMs = performance.now() - t0
      // tokenize so the bench output matches the real path
      const tokenized = substitutor.process(out)
      const flushed = substitutor.flush()
      const finalOut = new Uint8Array(tokenized.length + flushed.length)
      finalOut.set(tokenized)
      finalOut.set(flushed, tokenized.length)
      const redactions = countMask(finalOut)
      return Response.json({
        cpuMs: Number(cpuMs.toFixed(2)),
        inBytes: input.length,
        outBytes: finalOut.length,
        redactions,
        engine: "rust-regex-wasm",
      })
    }

    if (!authorized(request, env)) {
      return new Response("forbidden", { status: 403 })
    }

    const upstreamBase = env.UPSTREAM_BASE.replace(/\/$/, "")
    const upstream = upstreamBase + url.pathname + url.search

    const headers = new Headers(request.headers)
    headers.delete("host")
    headers.delete("content-length")
    for (const h of FORWARD_DROP) headers.delete(h)

    let body: ReadableStream<Uint8Array> | undefined
    if (request.body && (request.method === "POST" || request.method === "PUT" || request.method === "PATCH")) {
      const maxBytes = Number(env.MAX_BODY_BYTES ?? 20971520)
      let seen = 0
      body = request.body.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            seen += chunk.length
            if (seen > maxBytes) throw new Error("body too large")
            const redacted = redactChunk(chunk, 0)
            const out = substitutor.process(redacted)
            if (out.length) controller.enqueue(out)
          },
          flush(controller) {
            const redacted = redactChunk(new Uint8Array(0), 1)
            const out = substitutor.process(redacted)
            if (out.length) controller.enqueue(out)
            const tail = substitutor.flush()
            if (tail.length) controller.enqueue(tail)
          },
        }),
      )
    }

    const upstreamResp = await fetch(upstream, {
      method: request.method,
      headers,
      body,
      // @ts-expect-error Workers-specific fetch options
      duplex: "half",
    })

    // Restore tokens -> secrets in the response stream (SSE-safe).
    const restorer = makeRestorer(mapping)
    const restoredBody = upstreamResp.body?.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          const out = restorer.process(chunk)
          if (out.length) controller.enqueue(out)
        },
        flush(controller) {
          const tail = restorer.flush()
          if (tail.length) controller.enqueue(tail)
        },
      }),
    )

    return new Response(restoredBody, upstreamResp)
  },
}

function countMask(buf: Uint8Array): number {
  // count §n§ tokens
  const text = new TextDecoder().decode(buf)
  const re = new RegExp(`${TOKEN_OPEN}(\\d+)${TOKEN_CLOSE}`, "g")
  let n = 0
  while (re.exec(text)) n++
  return n
}