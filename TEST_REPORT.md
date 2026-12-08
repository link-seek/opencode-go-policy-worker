# opencode-go-policy-worker — 测试报告

生成时间：2026-12-08 · 仓库：`link-seek/opencode-go-policy-worker` · main `ffa91e7`

## 1. 功能正确性

| 用例 | 结果 |
|---|---|
| 脱敏计数（1MB / 4MB / 5MB） | 7 / 21 / 28 处（与 JS 单通道完全一致） |
| 流式 vs 整包 byte-equality | `stream===full: true`（所有尺寸） |
| 干净载荷（无密钥） | 0 处脱敏，输出 byte-identical |
| 交叉 chunk 边界（密钥被 TCP 拆分） | 0 漏脱敏（holdback = window-1 = 519B 保证） |
| 哨兵完备性（check-anchors.mjs） | 64/64 真实匹配全部携带触发锚点，0 漏报 |
| 可逆还原 round-trip | `sk-proj-…` → `§M0§` 上游 → `sk-proj-…` 客户端，content + reasoning 双还原 |

## 2. 性能（Rust regex → WASM，12 条规则，825KB）

### 本地（Xeon Gold 6266C @3.0GHz，Node v22）

| 载荷 | wasm-full | wasm-stream | vs JS 15-pass |
|---|---|---|---|
| 1MB | 3.7ms | 4.3ms | 55.9ms → **15x** |
| 4MB | 16.1ms | 18.1ms | 236.3ms → **14x** |
| 5MB | 17.9ms | 18.0ms | 305.6ms → **17x** |
| 内存（5MB） | — | 峰值 +0.1MB | JS +110MB |

### GH runner（Node 24，EPYC 9V74）

| 载荷 | wasm-full | wasm-stream | js-combined |
|---|---|---|---|
| 1MB | 2.6ms | 3.2ms | 2.0ms |
| 4MB | 9.7ms | 13.0ms | 8.9ms |
| 5MB | 13.1ms | 12.1ms | 11.0ms |

### 真实边缘（LAX PoP，wrangler tail 平台 cpuTime，30 请求）

| 载荷 | 热态 CPU | 冷启动 | 免费版 10ms |
|---|---|---|---|
| 1MB | 7ms | 36~171ms | ✅ 贴线 |
| 4MB | 31ms | 36~171ms | ❌ 超 3 倍 |
| 5MB | 38ms | 36~171ms | ❌ 超 4 倍 |
| outcome | 全部 ok，**0 次 1102**（测试账号为付费档） | | |

## 3. 边界与限制

### 免费版 vs 付费版

| | 免费版 | Paid ($5/月) |
|---|---|---|
| 单次 CPU | 10ms | 30s |
| 1MB | ✅ 7ms | ✅ |
| 4MB (≈1M token) | ❌ 31ms | ✅ |
| 冷启动 171ms | ❌ 必挂 | ✅ |

### 区域限制（已确认）

* `deepseek-v4.1-flash`：全球可用 ✅
* `beam-contributor` / `muse-spark`：**大陆不可用**，且 **Workers 路径永远 403**——上游看固定 egress IP `2a06:98c0:3600::103`，地理库标北京，Paid 也救不了
* k8s 网关（国内出口）是区域受限模型的唯一可行路径

## 4. 安全修复

### Header 泄露（已修，PR #1）

* **修前**：上游 httpbin 回显 `Cf-Connecting-Ip: 121.37.127.185`（真实客户端 IP）、`Cookie`、`Referer`、CF 元数据
* **修后**：全部剥离，仅转发业务必需头；`x-opencode-session` 保留
* 验证：httpbin echo 断言上游**收不到**这些头 ✅

### 可逆脱敏

* 上游永远只看到 `§M<n>§` 占位符，真实密钥不离开本机
* 网关不落盘、不进 KV，映射随请求结束丢弃
* 工具调用参数中的占位符在响应流里还原成明文

## 5. 优化实验记录（均失败，留作参考）

| 方案 | 实测 | 结论 |
|---|---|---|
| 哨兵预过滤（整包跳过） | 1.00x（1MB 2.95→2.96ms） | ❌ 语义上不可能：真实载荷 1KB 内就撞锚点 |
| 稀有字节锚点 | 1.00x（1MB 2.94→2.93） | ❌ 同上 |
| 结构感知（只扫 content） | 1.07x（纯文本）/ 100x（带图） | ⚠️ 图少时无收益 |
| 增量脱敏（prefix 缓存） | 理论 ~1.5ms/4MB | ⚠️ 需 WASM memcmp（JS 校验 13ms 爆预算），内存 8MB/session，工程量大，未实现 |
| SIMD | 未测 | ⚠️ 扫描不是瓶颈，单独上≈0 收益 |

**最终决策**：不继续微优化，1MB 已在免费版线内，4MB 走 Paid 或 k8s。

## 6. 规则变更（PR #1）

15 → 12 条，删 `cn-phone` / `email` / `cn-id-card`（按用户要求聚焦密钥，且这三条是 regex 元凶）。

## 7. 当前线上状态

* **正式网关**：`https://policy.linkseek.net.cn`（活着，reversible 模式，纯透传 + header 剥离 + 12 条规则）
* **k8s 网关**：集群内，主力
* **测试网关**：已全删（worker + DNS + route）
* **PR #1**：已合并 `dcd9a1f`
* **CI**：bench-node + bench-workers 全绿

## 8. 待办

- [ ] CF rate limiting：Security → WAF → Rate Limiting，单 IP 20 req/min（5 分钟）
- [ ] README 补"免费/付费边界 + 区域限制"表
- [ ] （可选）README 补 reversible 设计说明