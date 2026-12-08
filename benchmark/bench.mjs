// Benchmark: 15 desensitization rules over large chat-completion bodies.
// Engines compared:
//   js-15pass   — 15 sequential JS RegExp replace passes (naive approach)
//   js-combined — one JS RegExp with all 15 patterns as alternation
//   wasm-full   — Rust regex (combined alternation, literal prefilters),
//                 full-buffer redact via WASM
//   wasm-stream — same engine, 64KB chunks through the sliding-window API
//
// CPU time is measured with process.cpuUsage() deltas (excludes I/O waits).
// Correctness gate: wasm-stream output must byte-equal wasm-full output.

import { readFileSync } from "node:fs"
import os from "node:os"

const ROOT = new URL("..", import.meta.url)
const rules = JSON.parse(readFileSync(new URL("./rules.json", import.meta.url), "utf8"))
const engineWasm = readFileSync(
  new URL("../engine/target/wasm32-unknown-unknown/release/policy_engine.wasm", import.meta.url),
)

const MASK = "***"

// ---------- WASM bridge ----------
const { instance } = await WebAssembly.instantiate(engineWasm, {})
const ex = instance.exports

function intoWasm(bytes) {
  const ptr = ex.walloc(bytes.length)
  new Uint8Array(ex.memory.buffer).set(bytes, ptr)
  return ptr
}

const windowSize = (() => {
  const lines = Buffer.from(rules.map((r) => `${r.maxLen}\t${r.pattern}`).join("\n"), "utf8")
  const ptr = intoWasm(lines)
  const w = ex.engine_init(ptr, lines.length)
  ex.wfree(ptr, lines.length)
  if (!w) throw new Error("engine_init failed (bad rule?)")
  return w
})()

function redactAll(bytes) {
  ex.engine_reset()
  const inPtr = intoWasm(bytes)
  const cap = bytes.length + 65536
  const outPtr = ex.walloc(cap)
  const n = ex.redact_all(inPtr, bytes.length, outPtr, cap)
  if (n < 0) throw new Error(`redact_all error ${n}`)
  const out = Buffer.from(new Uint8Array(ex.memory.buffer, outPtr, n)) // copy
  ex.wfree(inPtr, bytes.length)
  ex.wfree(outPtr, cap)
  return out
}

function redactStream(bytes, chunkSize, onChunk) {
  ex.engine_reset()
  const parts = []
  const cap = chunkSize + 65536
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    const isLast = i + chunkSize >= bytes.length ? 1 : 0
    const inPtr = intoWasm(chunk)
    const outPtr = ex.walloc(cap)
    const n = ex.redact_chunk(inPtr, chunk.length, isLast, outPtr, cap)
    if (n < 0) throw new Error(`redact_chunk error ${n}`)
    parts.push(Buffer.from(new Uint8Array(ex.memory.buffer, outPtr, n))) // copy
    ex.wfree(inPtr, chunk.length)
    ex.wfree(outPtr, cap)
    onChunk?.()
  }
  if (bytes.length === 0) {
    const outPtr = ex.walloc(cap)
    const n = ex.redact_chunk(0, 0, 1, outPtr, cap)
    if (n > 0) parts.push(Buffer.from(new Uint8Array(ex.memory.buffer, outPtr, n)))
    ex.wfree(outPtr, cap)
  }
  return Buffer.concat(parts)
}

// ---------- JS engines ----------
// Rust regex: (?i) prefix and (?-u:\b) ASCII boundaries; JS equivalents:
// (?i) -> ES2025 modifier group (?i:...) when supported, else "i" flag;
// (?-u:\b) -> plain \b (JS \b is ASCII)
const supportsModifiers = (() => {
  try {
    new RegExp("(?i:a)")
    return true
  } catch {
    return false
  }
})()
// (?i) / (?i-u) prefixes -> JS modifier group or "i" flag; (?-u:\b) -> \b (JS \b is ASCII)
const toJs = (p) => {
  let out = p
  if (out.startsWith("(?i-u)")) out = supportsModifiers ? `(?i:${out.slice(6)})` : out.slice(6)
  else if (out.startsWith("(?i)")) out = supportsModifiers ? `(?i:${out.slice(4)})` : out.slice(4)
  return out.replaceAll("(?-u:\\b)", "\\b")
}
const jsFlags = (p) => (p.startsWith("(?i") && !supportsModifiers ? "gi" : "g")
const jsRegexes = rules.map((r) => new RegExp(toJs(r.pattern), jsFlags(r.pattern)))
const jsCombined = supportsModifiers
  ? new RegExp(`(?:${rules.map((r) => `(${toJs(r.pattern)})`).join("|")})`, "g")
  : null

let _jsCounter = 0
function js15pass(str) {
  _jsCounter = 0
  let out = str
  for (const re of jsRegexes) {
    out = out.replace(re, () => `\x00M${_jsCounter++}\x00`)
  }
  return out
}
function jsCombinedPass(str) {
  if (!jsCombined) return null
  _jsCounter = 0
  return str.replace(jsCombined, () => `\x00M${_jsCounter++}\x00`)
}

// ---------- measurement ----------
function cpuOf(fn) {
  const before = process.cpuUsage()
  const result = fn()
  const d = process.cpuUsage(before)
  return { ms: (d.user + d.system) / 1000, result }
}

function measure(fn, { warmup = 2, runs = 5 }) {
  for (let i = 0; i < warmup; i++) fn()
  const samples = []
  for (let i = 0; i < runs; i++) samples.push(cpuOf(fn).ms)
  samples.sort((a, b) => a - b)
  return {
    min: samples[0],
    median: samples[Math.floor(samples.length / 2)],
    max: samples[samples.length - 1],
  }
}

const countMasks = (buf) => {
  const s = Buffer.isBuffer(buf) ? buf : Buffer.from(buf)
  // sentinel form: \x00M<n>\x00  (reversible token placeholder)
  let count = 0
  for (let i = 0; i < s.length; i++) {
    if (s[i] === 0) {
      // find closing NUL
      let j = i + 1
      if (j < s.length && s[j] === 0x4d) { // 'M'
        j++
        while (j < s.length && s[j] >= 0x30 && s[j] <= 0x39) j++
        if (j < s.length && s[j] === 0) count++
      }
    }
  }
  return count
}

// ---------- run ----------
// Each size runs twice: secret-bearing (correctness gate + worst case) and
// secret-free `-clean` (prefilter fast path: expect 0 redactions and
// output identical to input).
const cases = ["1MB", "1MB-clean", "4MB", "4MB-clean", "5MB", "5MB-clean"]
const payloads = Object.fromEntries(
  cases.map((s) => [s, readFileSync(new URL(`./payloads/chat-${s}.json`, import.meta.url))]),
)

console.log(`# opencode-go-policy engine benchmark`)
console.log(`- node: ${process.version}, cpu: ${os.cpus()[0].model}`)
console.log(`- rules: ${rules.length}, sliding window: ${windowSize} bytes`)
console.log(`- mask: "${MASK}", stream chunk: 64KB\n`)

const rows = []
const correctness = []
for (const size of cases) {
  const body = payloads[size]
  const bodyStr = body.toString("utf8")

  const wasmFullOut = redactAll(body)
  const wasmStreamOut = redactStream(body, 65536)
  const streamEqualsFull = wasmStreamOut.equals(wasmFullOut)
  const redactions = countMasks(wasmFullOut)
  const isClean = size.endsWith("-clean")
  // NOTE: payloads literally contain `***` inside code samples (266x in
  // 1MB-clean), so mask counting is inflated by pre-existing masks. The
  // clean gate is therefore byte-equality: with no triggers the engine
  // must return the input untouched.
  if (isClean && !wasmFullOut.equals(body)) {
    throw new Error(`clean payload ${size}: output differs from input`)
  }
  correctness.push({ size, streamEqualsFull, redactions })

  const jsOut = js15pass(bodyStr)
  const jsCombOut = jsCombinedPass(bodyStr)
  void jsOut

  const t = {}
  t["js-15pass"] = measure(() => js15pass(bodyStr), { warmup: 1, runs: 5 })
  if (jsCombined) t["js-combined"] = measure(() => jsCombinedPass(bodyStr), { warmup: 1, runs: 5 })
  t["wasm-full"] = measure(() => redactAll(body), { warmup: 2, runs: 10 })
  t["wasm-stream"] = measure(() => redactStream(body, 65536), { warmup: 2, runs: 10 })

  for (const [engine, m] of Object.entries(t)) {
    rows.push({ size, engine, ...m })
  }
  console.log(
    `${size}: js15=${countMasks(jsOut)} jsComb=${countMasks(jsCombOut ?? "")} wasm=${countMasks(wasmFullOut)} redactions | stream===full: ${streamEqualsFull}`,
  )
}

console.log(`\n| payload | engine | cpu median (ms) | cpu min | cpu max |`)
console.log(`|---|---|---|---|---|`)
for (const r of rows) {
  console.log(`| ${r.size} | ${r.engine} | ${r.median.toFixed(1)} | ${r.min.toFixed(1)} | ${r.max.toFixed(1)} |`)
}

// ---------- memory profile (5MB) ----------
console.log(`\n## memory profile (5MB payload)`)
{
  const body = payloads["5MB"]
  globalThis.gc?.()
  const base = process.memoryUsage().heapUsed
  let peak = 0
  const out = redactStream(body, 65536, () => {
    peak = Math.max(peak, process.memoryUsage().heapUsed - base)
  })
  console.log(`- wasm-stream (64KB chunks): peak heap delta ≈ ${(peak / 1024 / 1024).toFixed(1)} MB (output ${(out.length / 1024 / 1024).toFixed(2)} MB)`)

  globalThis.gc?.()
  const base2 = process.memoryUsage().heapUsed
  const str = body.toString("utf8")
  const out2 = js15pass(str)
  const peak2 = process.memoryUsage().heapUsed - base2
  console.log(`- js-15pass full-buffer: heap delta ≈ ${(peak2 / 1024 / 1024).toFixed(1)} MB (input string + output)`)
  void out2
}

console.log(`\ncorrectness: ${correctness.map((c) => `${c.size} stream===full:${c.streamEqualsFull} (${c.redactions} redactions)`).join("; ")}`)
