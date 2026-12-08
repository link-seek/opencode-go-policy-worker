/**
 * opencode-go-policy-worker — streaming LLM redaction gateway on Cloudflare Workers.
 *
 * Reversible, format-preserving-ish: each secret is replaced by §<cipher>§
 * where <cipher> is a keyed Caesar shift of the secret over printable ASCII
 * (same length). The upstream sees the cipher; the gateway decrypts the
 * cipher back to the secret on the response path. No mapping table needed —
 * decrypt is deterministic given the key.
 */

import engineModule from "../engine.wasm"
import bundledRules from "../rules.txt"

interface EngineExports {
  memory: WebAssembly.Memory
  engine_init(ptr: number, len: number): number
  engine_window(): number
  engine_reset(): void
  engine_set_key(ptr: number, len: number): number
  redact_all(ptr: number, len: number, outPtr: number, outCap: number): number
  redact_chunk(ptr: number, len: number, isLast: number, outPtr: number, outCap: number): number
  decrypt_token(tokenPtr: number, tokenLen: number, outPtr: number, outCap: number): number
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
    // key from env (optional); default baked into wasm
    if (env.REDACT_KEY) {
      const kb = new TextEncoder().encode(env.REDACT_KEY)
      const kp = ex.walloc(kb.length)
      new Uint8Array(ex.memory.buffer).set(kb, kp)
      ex.engine_set_key(kp, kb.length)
      ex.wfree(kp, kb.length)
    }
    engineReady = true
  }
  return ex.engine_window()
}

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

// Decrypt a §...§ token in place. Returns the plaintext string or null.
function decryptTokenBytes(tok: Uint8Array): string | null {
  const inPtr = intoWasm(tok)
  const cap = tok.length
  const outPtr = ex.walloc(cap)
  const n = ex.decrypt_token(inPtr, tok.length, outPtr, cap)
  ex.wfree(inPtr, tok.length)
  if (n < 0) { ex.wfree(outPtr, cap); return null }
  const out = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, outPtr, n))
  ex.wfree(outPtr, cap)
  return out
}

// Restore §cipher§ -> secret in a byte stream. Carry for split tokens.
function makeRestorer() {
  // token form: §<cipher>§  (cipher = printable ASCII, no § inside)
  const re = /\|[^|]+\|/g
  let carry = new Uint8Array(0)
  return {
    process(chunk: Uint8Array): Uint8Array {
      const merged = new Uint8Array(carry.length + chunk.length)
      merged.set(carry)
      merged.set(chunk, carry.length)
      const hold = Math.min(64, merged.length)
      const processable = merged.subarray(0, merged.length - hold)
      const held = merged.subarray(merged.length - hold)
      const text = new TextDecoder().decode(processable)
      const restored = text.replace(re, (_m, cipher) => {
        const tok = `§${cipher}§`
        const bytes = new TextEncoder().encode(tok)
        const p = intoWasm(bytes)
        const cap = bytes.length
        const op = ex.walloc(cap)
        const n = ex.decrypt_token(p, bytes.length, op, cap)
        let result = _m
        if (n >= 0) result = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, op, n))
        ex.wfree(p, bytes.length)
        ex.wfree(op, cap)
        return result
      })
      const out = new TextEncoder().encode(restored)
      const result = new Uint8Array(out.length + held.length)
      result.set(out)
      result.set(held, out.length)
      carry = held.slice()
      return result
    },
    flush(): Uint8Array {
      const text = new TextDecoder().decode(carry)
      const restored = text.replace(re, (_m, cipher) => {
        const tok = `§${cipher}§`
        const bytes = new TextEncoder().encode(tok)
        const p = intoWasm(bytes)
        const cap = bytes.length
        const op = ex.walloc(cap)
        const n = ex.decrypt_token(p, bytes.length, op, cap)
        let result = _m
        if (n >= 0) result = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, op, n))
        ex.wfree(p, bytes.length)
        ex.wfree(op, cap)
        return result
      })
      carry = new Uint8Array(0)
      return new TextEncoder().encode(restored)
    },
  }
}

interface Env {
  UPSTREAM_BASE?: string
  RULES_URL?: string
  REDACT_KEY?: string
  MAX_BODY_BYTES?: string
}

const FORWARD_DROP = [
  "cf-connecting-ip", "cf-connecting-ipv6", "cf-ipcountry", "cf-pseudo-ipv4",
  "true-client-ip", "x-real-ip", "x-client-ip", "x-forwarded-for",
  "x-forwarded-host", "x-forwarded-proto", "forwarded",
  "cf-ray", "cf-visitor", "cf-worker", "cf-ew-via", "cf-request-id", "cdn-loop",
  "cookie", "referer",
  // Prevent gzip/br responses: we scan/restore the body as text.
  "accept-encoding",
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

    await ensureEngine(env)
    ex.engine_reset()
    if (env.REDACT_KEY) {
      const kb = new TextEncoder().encode(env.REDACT_KEY)
      const kp = ex.walloc(kb.length)
      new Uint8Array(ex.memory.buffer).set(kb, kp)
      ex.engine_set_key(kp, kb.length)
      ex.wfree(kp, kb.length)
    }

    if (url.pathname === "/bench" && request.method === "POST") {
      const input = new Uint8Array(await request.arrayBuffer())
      const t0 = performance.now()
      const out = redactAll(input)
      const cpuMs = performance.now() - t0
      const redactions = countMask(out)
      return Response.json({
        cpuMs: Number(cpuMs.toFixed(2)),
        inBytes: input.length,
        outBytes: out.length,
        redactions,
        engine: "rust-regex-wasm",
      })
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
            if (redacted.length) controller.enqueue(redacted)
          },
          flush(controller) {
            const redacted = redactChunk(new Uint8Array(0), 1)
            if (redacted.length) controller.enqueue(redacted)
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

    const restorer = makeRestorer()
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
  const text = new TextDecoder().decode(buf)
  const re = /\|[^|]+\|/g
  let n = 0
  while (re.exec(text)) n++
  return n
}
