// A/B harness: compare two engine builds on identical inputs.
// Usage: node ab.mjs <baseline.wasm> <candidate.wasm>
// Prints CPU-time medians (process.cpuUsage deltas) per payload class.
import { readFileSync } from "node:fs"

const [, , basePath, candPath] = process.argv
const rulesTxt = readFileSync(new URL("./benchmark/rules.txt", import.meta.url), "utf8")

const load = async (p) => (await WebAssembly.instantiate(readFileSync(p), {})).instance.exports
const setup = async (p) => {
  const ex = await load(p)
  const b = Buffer.from(rulesTxt, "utf8")
  const ptr = ex.walloc(b.length)
  new Uint8Array(ex.memory.buffer).set(b, ptr)
  const w = ex.engine_init(ptr, b.length)
  ex.wfree(ptr, b.length)
  if (!w) throw new Error(`engine_init failed for ${p}`)
  return ex
}

const run = (ex, body) => {
  const ip = ex.walloc(body.length)
  new Uint8Array(ex.memory.buffer).set(body, ip)
  const cap = body.length + 65536
  const op = ex.walloc(cap)
  const n = ex.redact_all(ip, body.length, op, cap)
  const out = Buffer.from(new Uint8Array(ex.memory.buffer, op, n))
  ex.wfree(ip, body.length)
  ex.wfree(op, cap)
  return n < 0 ? null : out
}

const cpu = (fn) => {
  const t0 = process.cpuUsage()
  fn()
  const d = process.cpuUsage(t0)
  return (d.user + d.system) / 1000
}

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b)
  return s[Math.floor(s.length / 2)]
}

const files = {
  "secret 1MB": "chat-1MB.json",
  "clean 1MB": "chat-1MB-clean.json",
  "lorem 1MB": "chat-1MB-lorem.json",
  "secret 4MB": "chat-4MB.json",
  "clean 4MB": "chat-4MB-clean.json",
}

const base = await setup(basePath)
const cand = await setup(candPath)

console.log(`| payload | baseline ms | candidate ms | speedup | identical output |`)
console.log(`|---|---|---|---|---|`)
for (const [label, file] of Object.entries(files)) {
  const body = readFileSync(new URL(`./benchmark/payloads/${file}`, import.meta.url))
  const bOut = run(base, body)
  const cOut = run(cand, body)
  const same = bOut && cOut && bOut.equals(cOut)
  for (let i = 0; i < 3; i++) {
    run(base, body)
    run(cand, body)
  }
  const bt = []
  const ct = []
  for (let i = 0; i < 9; i++) {
    bt.push(cpu(() => run(base, body)))
    ct.push(cpu(() => run(cand, body)))
  }
  const bm = median(bt)
  const cm = median(ct)
  console.log(
    `| ${label} | ${bm.toFixed(2)} | ${cm.toFixed(2)} | ${(bm / cm).toFixed(2)}x | ${same ? "yes" : "NO"} |`,
  )
  if (!same) console.log(`  !! output mismatch on ${label}`)
}
