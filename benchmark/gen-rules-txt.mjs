// Convert benchmark/rules.json → benchmark/rules.txt (engine line format: maxLen<TAB>pattern)

import { readFileSync, writeFileSync } from "node:fs"

const rules = JSON.parse(readFileSync(new URL("./rules.json", import.meta.url), "utf8"))
const txt = rules.map((r) => `${r.maxLen}\t${r.pattern}`).join("\n") + "\n"
writeFileSync(new URL("./rules.txt", import.meta.url), txt)
console.log(`rules.txt: ${rules.length} rules`)
