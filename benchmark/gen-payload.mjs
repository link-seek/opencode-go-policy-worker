// Generate a realistic OpenAI-compatible chat completion request body
// (models an opencode coding session: system prompt + many messages with
// file contents / terminal output) with secrets sprinkled at a realistic
// density (~1 per 150KB). Deterministic: seeded PRNG, no external deps.

import { writeFileSync, mkdirSync } from "node:fs"

const CLEAN = process.argv.includes("--clean");

function mulberry32(seed) {
  return function () {
    seed |= 0
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const SECRET_GENERATORS = [
  () => `AK${randToken(20)}`,
  () => `sk-${randToken(48)}`,
  () => `ghp_${randToken(36)}`,
  () => `eyJ${randToken(24)}.${randToken(28)}.${randToken(16)}`,
  () => `AKIA${randUpper(16)}`,
  () => `aws_secret_access_key = '${randToken(40)}'`,
  () => `-----BEGIN RSA PRIVATE KEY-----`,
  () => `138${Math.floor(rand() * 100000000).toString().padStart(8, "0")}`,
  () => `user${Math.floor(rand() * 1000)}@example-corp.com`,
  () => `11010119900307${Math.floor(rand() * 1000).toString().padStart(3, "0")}X`,
  () => `Bearer ${randToken(64)}`,
  () => `xoxb-${randToken(24)}`,
  () => `AIza${randToken(35)}`,
  () => `api_key = '${randToken(32)}'`,
  () => `postgresql://admin:${randToken(20)}@db.internal:5432/prod`,
]

let rand
function randToken(n) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
  let s = ""
  for (let i = 0; i < n; i++) s += chars[Math.floor(rand() * chars.length)]
  return s
}
function randUpper(n) {
  let s = ""
  for (let i = 0; i < n; i++) s += "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[Math.floor(rand() * 36)]
  return s
}

const CODE_SNIPPETS = [
  `export async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url)
  if (url.pathname === "/health/liveliness") return new Response("ok")
  const auth = request.headers.get("authorization") ?? ""
  if (auth !== \`Bearer \${env.GATEWAY_TOKEN}\`) return new Response("forbidden", { status: 403 })
  const upstream = new URL(request.url)
  upstream.host = "opencode.ai"
  return fetch(upstream, { method: request.method, headers: request.headers, body: request.body })
}`,
  `func reconcile(ctx context.Context, req *ReconcileRequest) error {
	pod := &corev1.Pod{}
	if err := r.client.Get(ctx, req.NamespacedName, pod); err != nil {
		if apierrors.IsNotFound(err) {
			return nil // deleted, nothing to do
		}
		return fmt.Errorf("get pod: %w", err)
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return nil
		}
	}
	return retry.OnError(retry.DefaultBackoff, isTransient, func() error {
		return r.client.Update(ctx, pod)
	})
}`,
  `SELECT s.session_id, s.model, count(*) AS turns, sum(t.tokens_in) AS tokens_in
FROM sessions s
JOIN turns t ON t.session_id = s.session_id
WHERE s.created_at >= now() - interval '7 days'
  AND s.namespace = $1
GROUP BY s.session_id, s.model
HAVING sum(t.tokens_in) > 100000
ORDER BY tokens_in DESC
LIMIT 50;`,
  `def stream_redact(chunks, rules):
    carry = b""
    for i, chunk in enumerate(chunks):
        carry += chunk
        is_last = i == len(chunks) - 1
        safe_end = len(carry) if is_last else max(0, len(carry) - WINDOW)
        out, cut = [], safe_end
        for m in RULES.finditer(carry):
            if m.start() >= cut:
                break
            if m.end() > safe_end:
                cut = m.start()
                break
            out.append(carry[len(out):m.start()])
            out.append(b"***")
        return b"".join(out) + carry[cut:]`,
  `apiVersion: apps/v1
kind: Deployment
metadata:
  name: opencode-go-policy
  namespace: opencode-go-policy
spec:
  replicas: 1
  strategy:
    type: Recreate
  template:
    spec:
      containers:
        - name: proxy
          image: swr.cn-north-9.myhuaweicloud.com/link-seek/opencode-go-policy:latest
          ports:
            - containerPort: 14002
          resources:
            limits:
              memory: 1Gi`,
  `// sliding window over the raw byte stream keeps memory flat:
// we only hold back (maxMatchLen - 1) bytes between chunks.
const LOOKBACK = maxMatchLen - 1
let carry = ""
for await (const part of request.body) {
  carry += decoder.decode(part, { stream: true })
  const safe = carry.length - LOOKBACK
  if (safe > 0) {
    controller.enqueue(redact(carry.slice(0, safe)))
    carry = carry.slice(safe)
  }
}
controller.enqueue(redact(carry)) // flush`,
]

function genPayload(targetBytes, seed = 42) {
  rand = mulberry32(seed)
  const messages = [
    {
      role: "system",
      content:
        "You are a coding agent operating inside a repository. Use the tools available. Follow the project style guide. Never expose credentials in your output.",
    },
  ]
  const snippets = CLEAN
    ? CODE_SNIPPETS.filter((s) => !s.includes("postgresql://"))
    : CODE_SNIPPETS
  let total = JSON.stringify(messages).length
  let i = 0
  let secretBudget = CLEAN ? 0 : targetBytes / 150000
  while (total < targetBytes) {
    const role = i % 2 === 0 ? "user" : "assistant"
    let content = ""
    // ~6-10KB per message: repeat snippets with variation
    const reps = 1 + Math.floor(rand() * 3)
    for (let r = 0; r < reps; r++) {
      content += `\n\n--- file: src/module${i}/part${r}.${["ts", "go", "sql", "py", "yaml", "js"][Math.floor(rand() * 6)]} ---\n`
      content += snippets[Math.floor(rand() * snippets.length)]
      content += `\n// context: revision ${Math.floor(rand() * 100000)}, branch dev, line ${Math.floor(rand() * 5000)}`
    }
    if (rand() < 0.4) {
      content += `\n\nTerminal output:\n$ kubectl get pods -n opencode-go-policy\nNAME                                  READY   STATUS    RESTARTS   AGE\nopencode-go-policy-7d9f8b6c5-x2k9p   1/1     Running   0          3d\n$ helm list -A\nNAME            NAMESPACE       REVISION   STATUS\ninfisical       infisical       1          deployed`
    }
    if (secretBudget > 0 && rand() < 0.5) {
      const gen = SECRET_GENERATORS[Math.floor(rand() * SECRET_GENERATORS.length)]
      content += `\n\nNOTE: upstream config uses ${gen()} — make sure this is not logged.`
      secretBudget--
    }
    messages.push({ role, content })
    total = JSON.stringify(messages).length
    i++
  }
  const body = JSON.stringify({ model: "opencode/go-1m", messages, stream: true })
  return body
}

const targets = [
  ["1MB", 1 * 1024 * 1024],
  ["4MB", 4 * 1024 * 1024],
  ["5MB", 5 * 1024 * 1024],
]

mkdirSync(new URL("./payloads/", import.meta.url), { recursive: true })
for (const [name, size] of targets) {
  const body = genPayload(size)
  const suffix = CLEAN ? "-clean" : "";
  const path = new URL(`./payloads/chat-${name}${suffix}.json`, import.meta.url)
  writeFileSync(path, body)
  const secrets = SECRET_GENERATORS.length
  console.log(`chat-${name}${suffix}.json: ${(body.length / 1024 / 1024).toFixed(2)} MB`)
}
console.log(`secret generator kinds: ${SECRET_GENERATORS.length}`)

// Zero-trigger control payload: plain prose with no secret-shaped tokens at
// all (no "bearer"/"secret"/"token"/"sk-"/"AK"/ "@"-addresses). This is the
// best case for the stage-0 sentry: the regex should never run at all.
const LOREM = (
  "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod " +
  "tempor incididunt ut labore et dolore magna aliqua enim ad minim veniam " +
  "quis nostrud exercitation ullamco laboris nisi aliquip ex ea commodo consequat"
).split(" ")
{
  let prose = ""
  let i = 0
  while (Buffer.byteLength(prose) < 1 * 1024 * 1024) {
    prose += LOREM[i % LOREM.length] + " "
    i++
    if (i % 12 === 0) prose += "\n"
  }
  const body = JSON.stringify({ model: "opencode/go-1m", messages: [{ role: "user", content: prose }], stream: true })
  const path = new URL("./payloads/chat-1MB-lorem.json", import.meta.url)
  writeFileSync(path, body)
  console.log(`chat-1MB-lorem.json: ${(body.length / 1024 / 1024).toFixed(2)} MB (zero-trigger control)`)
}
