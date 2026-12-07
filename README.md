# opencode-go-policy-worker

`opencode-go-policy` 网关的 **Cloudflare Workers 流式版**：Rust regex 引擎编译成 WASM，请求体流式滑窗脱敏，SSE 原样透传。本仓库用三组实测回答一个问题：**这个网关能不能塞进 Workers 免费版（10ms CPU / 128MB 内存 / $0）？**

## 结论（实测数据支撑）

| 场景 | 真实边缘 CPU（wrangler tail，平台计量） | 免费版 10ms 判定 |
|---|---|---|
| 常规请求（≤1MB，热态） | **7 ms** | ✅ 可行 |
| 大上下文（4MB，热态） | **31 ms** | ❌ 超线 3 倍 |
| 大上下文（5MB，热态） | **38 ms** | ❌ 超线 4 倍 |
| 冷启动（新 isolate + WASM 编译） | 36–171 ms | ⚠️ 必超，靠偶发弹性 |

**结论：免费版能跑日常编码流量（绝大多数请求 <1MB），但 1M-token 级大上下文请求热态 CPU 31-38ms，持续超 10ms 会被杀（Error 1102）。** 要么 $5/月 Workers Paid（30s CPU，彻底解决），要么主力留 k3s、Workers 版只接小请求。

## 架构

```
client ──POST /chat/completions──▶ Worker
                                    │ 滑窗流式脱敏（Rust regex → WASM, 825KB）
                                    │ 内存峰值 = O(窗口) ≈ 常数（实测 0.1MB）
                                    ▼
                              UPSTREAM_BASE（opencode.ai/zen/go/v1）
                                    │
                              SSE 流式响应原样透传
```

## 三个实测发现（踩坑记录）

### 1. Unicode `\b` 是 200 倍性能陷阱

15 条规则单条都 <1ms/MB，合成一个 alternation 后 **765ms/MB**。对照实验定位：

| 实验 | 1MB 耗时 |
|---|---|
| 15 条规则各自单独扫 | 2.94 ms |
| 合并 alternation（默认） | **765.21 ms** |
| 合并 + `dfa_size_limit=256MB` | 784.79 ms（不是缓存问题） |
| **合并 + `(?-u:\b)` ASCII 词边界** | **3.67 ms** ✅ |

根因：regex 的 lazy DFA 不支持 Unicode 词边界，联合 regex 混入一个 `\b` 就整体路由到慢速引擎（PikeVM ~1.3MB/s）。**改 `(?-u:\b)` 快 200 倍**，对脱敏场景语义完全正确。同理 `(?i)` → `(?i-u)`、`\s` → `[ \t]`，砍掉 unicode feature 后 WASM 从 1.13MB 降到 825KB（冷启动更便宜）。

### 2. Workers 冻结时钟：`performance.now()` 测纯计算永远是 0

官方文档（Spectre 缓解）：**没有 I/O 时 performance.now()/Date.now() 不前进**。Worker 自测 CPU 全部返回 0。正确姿势是 `wrangler tail` 读平台自己的 cpuTime 计量（毫秒）。

### 3. 冷启动主导边缘 CPU

真实边缘上每个冷 isolate 首请求 CPU 36-171ms（WASM 实例化 + Liftoff 基线编译），远大于脱敏计算本身。连续打请求热身后：1MB 降到 7ms。低流量场景每次请求都接近冷启动成本。

## 完整实测数据

### 本地（Node 24 + WASM，Intel Pentium G6405T @3.5GHz）

| payload | js-15pass | js-combined | **wasm-full** | **wasm-stream (64KB)** |
|---|---|---|---|---|
| 1MB | 36.3 ms | 34.8 ms | **3.2 ms** | **3.5 ms** |
| 4MB | 174.2 ms | 140.2 ms | **12.4 ms** | **12.1 ms** |
| 5MB | 220.7 ms | 176.1 ms | **15.6 ms** | **16.8 ms** |

- WASM 引擎比 JS regex 快 **12 倍**；流式与整包输出逐字节一致（289/1082/1387 处脱敏全命中）
- 内存：流式峰值堆增量 **≈0.1MB**（5MB body）；JS 整包 ≈ 19.5MB

### GH runner（Xeon 6975P-C，CI artifact）

| payload | wasm-full | wasm-stream |
|---|---|---|
| 1MB | 4.1 ms | 4.3 ms |
| 4MB | 14.7 ms | 16.7 ms |
| 5MB | 19.8 ms | 20.5 ms |

### 真实 Workers 边缘（wrangler tail 平台计量，LAX PoP，825KB WASM）

10 连发取热态（冷启动 36-171ms，热态见下）：

| payload | 热态 CPU | 免费版 10ms |
|---|---|---|
| 1MB | **7 ms** | ✅ |
| 4MB | **31 ms** | ❌ |
| 5MB | **38 ms** | ❌ |

30 个请求（含大量 >100ms CPU 的冷启动）全部 outcome=ok、零 1102——注意：**测试账号是付费档**（有 R2 Paid 订阅，Workers 大概率同为付费），所以"零击杀"不能外推到免费版；免费版判定只看上表 CPU 数字 vs 10ms。

## 使用

```bash
# 本地基准（纯 node，无 npm 依赖）
./build.sh                                # cargo build + stage wasm/rules 到 worker/
node benchmark/gen-payload.mjs            # 生成 1/4/5MB 测试载荷
node benchmark/bench.mjs                  # 跑基准

# 部署（worker/ 已含编译好的 engine.wasm + rules.txt）
cd worker && npx wrangler deploy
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
- **`maxLen` 必须不小于该规则可能的最长匹配**——它决定滑窗大小，低估会漏跨 chunk 边界的匹配
- **不要用裸 `\b` / `(?i)` / `\s`**（Unicode 特性是 200 倍陷阱且增大二进制），用 `(?-u:\b)` / `(?i-u)` / `[ \t]`
- 带字面前缀的规则（`sk-`、`ghp_`、`AKIA`…）近零成本；纯字符类开头的规则（手机号、邮箱）是主要成本来源

## CI（push 自动跑）

`.github/workflows/bench.yml`：
1. **bench-node**：GH runner 重跑全套基准
2. **bench-workers**：用组织密钥 `CF_PARENT_TOKEN` 部署一次性 Worker `opencode-go-policy-bench` → 30 个真实请求（1/4/5MB × 10 连发）→ `wrangler tail` 抓平台 cpuTime → 测完自动删除 Worker

## 目录

```
engine/    Rust 引擎（cdylib → wasm32-unknown-unknown，无 unicode，825KB）
  src/bin/profile-rules.rs   单规则剖析
  src/bin/experiments.rs     架构对照实验（Unicode \b 定位）
benchmark/ 规则 + 载荷生成 + 基准（纯 node，无依赖）
worker/    Workers 网关（wrangler + TS；engine.wasm/rules.txt 已提交可直接部署）
.github/workflows/bench.yml CI：node 基准 + 真实边缘实测
```
