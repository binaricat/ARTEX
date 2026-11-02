---
name: request-smuggling
description: HTTP 请求走私（CL.TE / TE.CL / TE.TE）的检测与验证。当目标前后端架构（代理/网关+应用服务器）对 Content-Length 与 Transfer-Encoding 的处理可能不一致、或出现不可解释的响应错位/超时/重复响应时加载本技能。
---

# 请求走私（HTTP Request Smuggling）

在**已授权**前提下验证此类缺陷。全部验证使用自证标记，不触碰真实用户数据。

---

## 边界与禁止

| 范围 | 允许 | 禁止 |
|---|---|---|
| **对象** | 授权范围内目标的对应功能点 | 未授权服务；第三方登录页/公共 OAuth 提供商的生产端点 |
| **载荷** | 自证标记、最小化验证请求 | 拒绝服务式压力（走私类绝不并发轰炸）、破坏数据完整性的写操作 |
| **证据** | 响应差异、报错文本、token 内容 | 持久化利用、留存他人凭据 |
| **收尾** | 记录 PoC 请求序列 | 不清理造成的缓存/状态污染（如污染了原型/缓存，等待过期或按平台规则复位） |

**一句话**：证明"缺陷存在且可利用"即停，绝不把验证推进成实际影响。

---

## 分 Phase 方法论

### Phase 0 — 差异面识别

- 用 traffic_search 找目标架构指纹：反向代理（nginx/cloudflare/ envoy）+ 应用服务器组合；HTTP/1.1 keep-alive 行为。
- 判定哪些端点接受 POST/PUT 且响应保持连接。
- 产出：候选端点清单 + 连接行为记录。

### Phase 1 — 差异探测（超时差异法，低噪声）

1. 发送「CL 与 TE 同时存在但相互矛盾」的请求：
   - CL 值 < 实际 body → 后端等待剩余字节 → **超时差异**（TE.CL 的典型信号）
   - chunked 终止符后附加数据 → 观察是否有第二个响应（CL.TE 的典型信号）
2. 每次只发一个探测请求，串行进行，绝不并发（走私探测的乱序会污染他人连接——这是红线）。
- 判定：超时差异 / 响应错位 / 重复响应 → desync 候选。

### Phase 2 — 走私验证（自证标记）

1. 用探针脚本 `scripts/smuggle_probe.py` 的载荷构造方式，走私一个带自证标记的 GET 到仅内部可达的路径。
2. 响应中出现走私端点内容 → **走私成立**。
3. 升级验证（仅在授权明确允许时）：走私绕过前端访问控制（如 /admin-smuggled 类路径）——只证明可达性，不读取数据。
- 全程记录请求字节序列（走私复现高度依赖精确字节）。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=http-request-smuggling；evidence=请求字节序列+双响应证据；注明变体（CL.TE/TE.CL）。
- 探测造成的连接错位会随连接关闭自然消散；不主动制造额外连接复用。

---

## 完成定义

- [ ] 每个发现的缺陷有明确的**判定证据**（响应/报错/状态差异，非猜测）
- [ ] 有基线对照（正常请求的行为，用于对比证明是"绕过"而非"本来如此"）
- [ ] report_finding 已提交：vulnclass、判定证据、复现请求序列
- [ ] 若与其它缺陷构成链（如越权+走私），在 chain-attack 方法论下记录组合
- [ ] 靶场自证：`python tools/selftest/harness.py` 对应检查项 PASS

---

## 与平台工具的契约

- **traffic_search / traffic_get**：查目标的代理链指纹与 keep-alive 行为（Phase 0）。
- **Bash**：`python3 skills/request-smuggling/scripts/smuggle_probe.py -u <前端URL> --out <目录>`（探针串行、单连接，符合本技能的低噪声约束）。
- **record_fact**：记录架构指纹与端点行为，供链式利用。
- **report_finding**：提交时附 report.json 的 findings 与响应字节证据。
