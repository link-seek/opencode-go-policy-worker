# opencode-go-policy-worker

`opencode-go-policy` 网关的 **Cloudflare Workers 流式版**：Rust regex 引擎编译成 WASM，请求体流式滑窗脱敏，SSE 原样透传。本仓库回答一个问题：**这个网关能不能塞进 Workers 免费版（10ms CPU / 128MB 内存 / $0）？**

## 架构

```
client ──POST /chat/completions──▶ Worker
                                    │ 滑窗流式脱敏（Rust regex → WASM）
                                    │ 内存峰值 = O(窗口) ≈ 常数
                                    ▼
                              UPSTREAM_BASE（opencode.ai/zen/go/v1）
                                    │
                              SSE 流式响应原样透传
```

- **引擎**：15 条脱敏规则合成一个 alternation，Rust `regex`（bytes）一次扫描完成全部规则；literal prefilter（memchr/Aho-Corasick）让带字面前缀的规则近零成本
- **流式**：`redact_chunk` 维护内部 carry，扣住最后 `window-1` 字节（window = 规则声明的最大匹配长度，当前 520B），跨 chunk 边界的匹配不漏不裂
- **规则**：`benchmark/rules.json`（源头）→ `rules.txt`（引擎行格式 `maxLen<TAB>pattern`），部署时打进 Worker，或 `RULES_URL` 远程拉取（R2）+ 5min 缓存

## 关键发现：Unicode `\b` 是 200 倍性能陷阱

15 条规则单条都 <1ms/MB，但合成一个 alternation 后 **765ms/MB**。逐条对照实验定位：

| 实验 | 1MB 耗时 |
|---|---|
| 15 条规则各自单独扫（15 pass） | 2.94 ms |
| 合并 alternation（默认） | **765.21 ms** |
| 合并 + `dfa_size_limit=256MB` | 784.79 ms（不是缓存问题） |
| **合并 + `(?-u:\b)` ASCII 词边界** | **3.67 ms** ✅ |

根因：regex 的 lazy DFA 不支持 Unicode 词边界，联合 regex 里只要混入一个 `\b`，整个联合体被路由到慢速引擎（PikeVM，~1.3MB/s）。**改用 `(?-u:\b)` 后快 200 倍**。对脱敏场景 ASCII 边界语义完全正确（数字/字母边界）。

## 实测数据（本地，Node 24 + WASM）

硬件：Intel Pentium Gold G6405T @ 3.50GHz（弱桌面 CPU；Workers 边缘为服务器级 CPU，通常更快）

| payload | js-15pass | js-combined | **wasm-full** | **wasm-stream (64KB)** |
|---|---|---|---|---|
| 1MB | 38.2 ms | 36.5 ms | **3.1 ms** | **3.6 ms** |
| 4MB | 176.8 ms | 146.5 ms | **11.3 ms** | **12.3 ms** |
| 5MB | 221.3 ms | 183.0 ms | **14.7 ms** | **14.7 ms** |

- WASM 引擎比 JS regex **快 12 倍**
- 流式与整包等价（输出逐字节一致，1387 处脱敏全部命中跨 chunk 边界样本）
- **内存**：流式峰值堆增量 ≈ **0.1MB**（5MB body）；JS 整包 ≈ 21.5MB。128MB 上限完全无压力

对照 Workers 免费版 10ms CPU/请求（本机弱 CPU 口径）：1MB ✅ 3.1ms；4MB ⚠️ 11.3ms；5MB ⚠️ 14.7ms。官方对偶发超限有弹性（"infrequently runs over the configured limit" 有 built-in flexibility），且边缘 CPU 快于本机。**真实边缘数据由 CI 实测**（见下）。

## CI 实测（push 自动跑）

`.github/workflows/bench.yml` 两个 job：

1. **bench-node**：GH runner（Xeon/EPYC 级）上重跑全套基准
2. **bench-workers**：用组织密钥 `CF_PARENT_TOKEN` 部署一次性 Worker `opencode-go-policy-bench`，POST 真实 1/4/5MB 载荷到 `/bench`，Worker 用 `performance.now()` 自测 CPU（同步纯计算，wall==CPU），**这是 Workers 边缘节点的真实数字**。测完自动删除

## 使用

```bash
# 本地基准（无需 npm，纯 node）
cargo build --release --target wasm32-unknown-unknown --manifest-path engine/Cargo.toml
node benchmark/gen-rules-txt.mjs && node benchmark/gen-payload.mjs
node benchmark/bench.mjs

# 部署（worker/ 已提交编译好的 engine.wasm + rules.txt）
cd worker && npx wrangler deploy
# wrangler.toml 配置 UPSTREAM_BASE / GATEWAY_TOKEN / RULES_URL
```

### 环境变量（对齐 k8s 版网关）

| 变量 | 说明 |
|---|---|
| `UPSTREAM_BASE` | 上游，如 `https://opencode.ai/zen/go/v1` |
| `GATEWAY_TOKEN` | 公网鉴权（`Authorization: Bearer ...`）；不设则开放（同 k8s 内网行为） |
| `RULES_URL` | 规则远程地址（R2）；不设用打包内置规则 |
| `MAX_BODY_BYTES` | 请求体上限，默认 20MB |

### 加规则

`benchmark/rules.json` 加一条 `{"name","pattern","maxLen"}`，注意：
- **`maxLen` 必须不小于该规则可能的最长匹配**——它决定滑窗大小，低估会漏匹配跨 chunk 边界的情况
- **不要用裸 `\b`**（Unicode 词边界会触发 200 倍减速），用 `(?-u:\b)`
- 带字面前缀的规则（`sk-`、`ghp_`、`AKIA`…）几乎零成本；纯字符类开头的规则（手机号、邮箱）是主要成本来源

## 目录

```
engine/    Rust 引擎（cdylib → wasm32-unknown-unknown）
  src/bin/profile-rules.rs   单规则剖析
  src/bin/experiments.rs    架构对照实验（Unicode \b 定位）
benchmark/ 规则 + 载荷生成 + 基准（纯 node，无依赖）
worker/    Workers 网关（wrangler + TS，engine.wasm/rules.txt 已提交）
.github/workflows/bench.yml CI：node 基准 + 真实边缘实测
```
