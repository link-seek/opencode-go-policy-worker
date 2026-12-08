/**
 * opencode-go-policy-worker — streaming LLM redaction gateway on Cloudflare Workers.
 *
 * Same contract as the k8s opencode-go-policy gateway, plus:
 *   - Rust regex engine compiled to WASM (15 rules, one combined pass)
 *   - request bodies streamed through a sliding-window redactor
 *     (peak memory stays flat regardless of body size)
 *   - responses (incl. SSE) passed through untouched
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
  walloc(len: number): number
  wfree(ptr: number, len: number): void
}

const MASK = "***"

/// Headers that must not reach the upstream: client identity (privacy) and
/// Cloudflare ingress metadata (meaningless after the hop).
const FORWARD_DROP = [
  // client IP / proxy chains (present when the client or an intermediate proxy set them)
  "cf-connecting-ip",
  "cf-connecting-ipv6",
  "cf-ipcountry",
  "cf-pseudo-ipv4",
  "true-client-ip",
  "x-real-ip",
  "x-client-ip",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "forwarded",
  // Cloudflare hop metadata
  "cf-ray",
  "cf-visitor",
  "cf-worker",
  "cf-ew-via",
  "cf-request-id",
  "cdn-loop",
  // credentials the upstream has no business receiving
  "cookie",
  "referer",
]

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

function redactAll(input: Uint8Array): Uint8Array {
  const inPtr = ex.walloc(input.length)
  new Uint8Array(ex.memory.buffer).set(input, inPtr)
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
  const inPtr = ex.walloc(chunk.length)
  new Uint8Array(ex.memory.buffer).set(chunk, inPtr)
  const cap = chunk.length + 65536
  const outPtr = ex.walloc(cap)
  const n = ex.redact_chunk(inPtr, chunk.length, isLast, outPtr, cap)
  if (n < 0) throw new Error(`redact_chunk error ${n}`)
  const out = new Uint8Array(ex.memory.buffer, outPtr, n).slice()
  ex.wfree(inPtr, chunk.length)
  ex.wfree(outPtr, cap)
  return out
}

function authorized(request: Request, env: Env): boolean {
  if (!env.GATEWAY_TOKEN) return true // open mode, mirrors the k8s deployment
  const expected = `Bearer ${env.GATEWAY_TOKEN}`
  return request.headers.get("authorization") === expected
}

interface Env {
  UPSTREAM_BASE?: string // e.g. https://opencode.ai/zen/go/v1
  RULES_URL?: string
  GATEWAY_TOKEN?: string
  MAX_BODY_BYTES?: string
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url)

    if (url.pathname === "/health/liveliness") {
      return new Response("ok", { status: 200 })
    }

    if (!authorized(request, env)) {
      return new Response("forbidden", { status: 403 })
    }

    await ensureEngine(env)

    if (url.pathname === "/bench" && request.method === "POST") {
      const input = new Uint8Array(await request.arrayBuffer())
      // measure the synchronous redact only — wall time == CPU time here
      const t0 = performance.now()
      const out = redactAll(input)
      const cpuMs = performance.now() - t0
      const redactions = out.length ? countMask(out) : 0
      return Response.json({
        cpuMs: Number(cpuMs.toFixed(2)),
        inBytes: input.length,
        outBytes: out.length,
        redactions,
        engine: "rust-regex-wasm",
      })
    }

    if (!env.UPSTREAM_BASE) {
      return new Response("UPSTREAM_BASE not configured", { status: 500 })
    }

    const upstreamBase = env.UPSTREAM_BASE.replace(/\/$/, "")
    const upstream = upstreamBase + url.pathname + url.search

    const headers = new Headers(request.headers)
    headers.delete("host")
    headers.delete("content-length")
    // Forward ONLY what the upstream needs. The client's identity must not
    // leak upstream, and the Cloudflare-internal headers describe *our*
    // ingress hop, which is meaningless (and misleading) to the upstream.
    // Note the TCP source is always this Worker's egress IP — no header can
    // change that, so stripping them hides the client without pretending to
    // be someone else.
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
            const out = redactChunk(chunk, 0)
            if (out.length) controller.enqueue(out)
          },
          flush(controller) {
            const out = redactChunk(new Uint8Array(0), 1)
            if (out.length) controller.enqueue(out)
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

    return new Response(upstreamResp.body, upstreamResp)
  },
}

function countMask(buf: Uint8Array): number {
  const mask = new TextEncoder().encode(MASK)
  let count = 0
  outer: for (let i = 0; i <= buf.length - mask.length; i++) {
    for (let j = 0; j < mask.length; j++) {
      if (buf[i + j] !== mask[j]) continue outer
    }
    count++
    i += mask.length - 1
  }
  return count
}
