---
name: oauth-flow-abuse
description: OAuth 2.0 / OIDC 授权流程缺陷的检测与验证：redirect_uri 校验绕过（前缀/宽松匹配）、授权码复用、state 缺失、隐式流 token 泄露。当目标存在第三方登录/授权（/authorize、/token、redirect 回调）时加载本技能。
---

# OAuth / OIDC 流程滥用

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

### Phase 0 — 流程测绘

1. 找授权入口：/oauth/authorize、/connect/authorize、/authorize；client_id 的来源（页面源码/JS 配置）。
2. 记录合法 redirect_uri（自己账号走一遍流程，用 traffic_search 抓真实回调域）。
3. 产出：授权端点 + client_id + 合法 redirect 清单。

### Phase 1 — 校验规则探测

1. **redirect_uri 变体矩阵**（每个变体单独完整请求）：
   - 前缀绕过：合法前缀 + 攻击域后缀（https://app.target.com.evil.io）
   - 子域利用：合法域的兄弟子域；路径穿越（https://app.target.com/../../evil）
   - 端口/协议变体：http://、:8080、 userinfo（https://evil.com@app.target.com）
2. **state 检查**：不带 state 请求 authorize → 看回调是否仍带 code；token 兑换是否要求 state。
- 判定：任何变体被接受（302 到攻击域）→ 校验缺陷候选。

### Phase 2 — 验证（自证域 + 自有账号）

1. 用**自己的测试账号**走授权，redirect_uri 指向自证域（记录收到的 code——证明 code 可被攻击域获取）。
2. code 复用：同一 code 兑换两次，第二次仍 200 → 复用成立。
3. 组合：前缀绕过 + 复用 → 攻击者可用窃取的 code 兑换 token（只证明兑换可行，不实际留存 token）。
- 全部交互用自己的账号；绝不触碰他人会话。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=oauth-misconfiguration；evidence=变体矩阵中被接受项 + 复用证据；标注影响的 grant_type 与 client。
- 记录每个被接受的 redirect 变体（修复验证要用）。

---

## 完成定义

- [ ] 每个发现的缺陷有明确的**判定证据**（响应/报错/状态差异，非猜测）
- [ ] 有基线对照（正常请求的行为，用于对比证明是"绕过"而非"本来如此"）
- [ ] report_finding 已提交：vulnclass、判定证据、复现请求序列
- [ ] 若与其它缺陷构成链（如越权+走私），在 chain-attack 方法论下记录组合
- [ ] 靶场自证：`python tools/selftest/harness.py` 对应检查项 PASS

---

## 与平台工具的契约

- **traffic_search**：抓自己账号授权流程的真实参数（Phase 0 测绘）。
- **Bash**：`python3 skills/oauth-flow-abuse/scripts/oauth_probe.py -u <base> --out <目录>`（自动跑变体矩阵+复用检查）。
- **WebFetch**：跟随 302 验证 Location（不实际访问攻击域）。
- **report_finding**：附 report.json（含每个变体的判定证据）。
