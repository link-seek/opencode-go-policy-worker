// Soundness check for the stage-0 rare-anchor prefilter.
//
// The prefilter may only claim "no match" when the regex provably matches
// nothing. This script mirrors the Rust anchor logic and, for every real
// match each rule finds in the corpus, asserts that at least one anchor
// inside that match fires. A match with no anchor = the sentry would skip
// a payload that DOES contain a secret (false negative) => leak.
import { readFileSync } from "node:fs"

const rules = JSON.parse(readFileSync(new URL("./rules.json", import.meta.url), "utf8"))

// --- mirror of engine/src/lib.rs ---
const ANCHOR = new Set()
for (const b of "KIJBXZCW") {
  ANCHOR.add(b.charCodeAt(0))
  ANCHOR.add(b.toLowerCase().charCodeAt(0))
}
ANCHOR.add("_".charCodeAt(0))
ANCHOR.add(":".charCodeAt(0))

const litAt = (buf, start, lit) => {
  if (start < 0 || start + lit.length > buf.length) return false
  for (let k = 0; k < lit.length; k++) {
    if ((buf.charCodeAt(start + k) | 32) !== lit.charCodeAt(k)) return false
  }
  return true
}

const anchorHit = (buf, i) => {
  const raw = buf.charCodeAt(i)
  if (raw === 95) {
    return (
      (i > 2 && litAt(buf, i - 3, "gh")) ||
      (i > 2 && litAt(buf, i - 3, "aws")) ||
      (i > 2 && litAt(buf, i - 3, "api"))
    )
  }
  if (raw === 58) return buf.charCodeAt(i + 1) === 47 && buf.charCodeAt(i + 2) === 47
  switch (raw | 32) {
    case 107: // k
      return (i > 0 && (litAt(buf, i - 1, "ak") || litAt(buf, i - 1, "sk"))) || (i > 1 && litAt(buf, i - 2, "to"))
    case 105: // i
      return i > 1 && litAt(buf, i - 2, "ak")
    case 106: // j
      return i > 1 && litAt(buf, i - 2, "ey")
    case 98: // b
      return litAt(buf, i, "bearer") || (i > 4 && litAt(buf, i - 5, "-----"))
    case 120: // x
      return litAt(buf, i, "xox")
    case 122: // z
      return i > 1 && litAt(buf, i - 2, "ai")
    case 99: // c
      return i > 1 && litAt(buf, i - 2, "se")
    case 119: // w
      return i > 3 && litAt(buf, i - 4, "pass")
    default:
      return false
  }
}

// node's RegExp lacks Rust modifier groups; convert the patterns we use
const toJs = (p) => {
  let out = p
  let flags = "g"
  if (out.startsWith("(?i-u)")) {
    // Node 24 supports modifier groups; Node 22 does not
    try {
      new RegExp("(?i:a)")
      out = `(?i:${out.slice(6)})`
    } catch {
      out = out.slice(6)
      flags = "gi"
    }
  }
  return new RegExp(out.replaceAll("(?-u:\\b)", "\\b"), flags)
}

const payloads = ["chat-1MB.json", "chat-4MB.json", "chat-5MB.json", "chat-1MB-clean.json"]
let checked = 0
let failures = 0
for (const file of payloads) {
  const buf = readFileSync(new URL(`./payloads/${file}`, import.meta.url), "utf8")
  for (const rule of rules) {
    const re = toJs(rule.pattern)
    let m
    while ((m = re.exec(buf)) !== null) {
      if (m[0].length === 0) break
      checked++
      // every byte of the match must be checked for a firing anchor
      let ok = false
      for (let i = m.index; i < m.index + m[0].length && !ok; i++) {
        if (ANCHOR.has(buf.charCodeAt(i)) && anchorHit(buf, i)) ok = true
      }
      if (!ok) {
        failures++
        console.log(`MISS ${file} ${rule.name}: ${JSON.stringify(m[0].slice(0, 60))}`)
      }
    }
  }
}
console.log(`\nmatches checked: ${checked}, anchors missing: ${failures}`)
if (failures) {
  console.log("SENTRY UNSOUND — these matches would be skipped")
  process.exit(1)
}
console.log("SENTRY SOUND on corpus: every match carries a firing anchor")
