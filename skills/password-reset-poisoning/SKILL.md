---
name: password-reset-poisoning
description: 密码重置投毒（Host 头/X-Forwarded-Host 注入重置链接）的检测与验证。当目标有「忘记密码」功能且链接由请求头构造时加载本技能。验证只用自己的测试账号收件箱。
---

# 密码重置投毒（Password Reset Poisoning）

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

### Phase 0 — 重置流程测绘

1. 用**自己的测试账号**走一遍完整重置：触发 → 收邮件 → 看链接形态（域名/端口/协议）。
2. 用 traffic_search 抓触发请求的原始头（Host、X-Forwarded-* 是否被处理）。
3. 产出：触发端点 + 链接构造特征 + 自己的正常基线链接。

### Phase 1 — 头部注入探测

1. 依次单独注入（每次只动一个头，避免歧义）：`X-Forwarded-Host`、`Host`、`X-Forwarded-Scheme`、`X-Original-URL`。
2. 注入值用**自证域**（如 attacker-probe.test），触发重置后读自己的收件箱。
3. 链接里的 host/协议变成自证域 → 投毒成立。
- 注意：Host 头改写可能让请求本身路由失败（前置代理按 Host 转发）——失败也是有用信号（说明有按 Host 路由层）。

### Phase 2 — 影响验证（自证闭环）

1. 证明 token 进入了投毒链接（自证域的 URL 里含 token 参数）→ 若这是真实攻击域，token 就到了攻击者手里。
2. **不搭建真实接收服务器**（链接形态即完整证据）；也绝不对他人账号触发重置。
3. 修复面验证建议：绝对 URL 白名单 / 不从请求头构造链接。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=password-reset-poisoning；evidence=基线链接 vs 投毒链接 + token 出现在投毒域。
- 记录哪个头是有效注入点（修复验证要用）。

---

## 完成定义

- [ ] 每个发现的缺陷有明确的**判定证据**（响应/报错/状态差异，非猜测）
- [ ] 有基线对照（正常请求的行为，用于对比证明是"绕过"而非"本来如此"）
- [ ] report_finding 已提交：vulnclass、判定证据、复现请求序列
- [ ] 若与其它缺陷构成链（如越权+走私），在 chain-attack 方法论下记录组合
- [ ] 靶场自证：`python tools/selftest/harness.py` 对应检查项 PASS

---

## 与平台工具的契约

- **Bash**：`python3 skills/password-reset-poisoning/scripts/reset_probe.py -u <base> --user <测试账号> --out <目录>`（基线+投毒自动对照，读模拟收件箱验证）。
- **traffic_search**：抓自己账号重置流程的原始请求头（Phase 0）。
- **report_finding**：附 report.json（基线/投毒链接对照）。
