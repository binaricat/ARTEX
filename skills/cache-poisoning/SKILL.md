---
name: cache-poisoning
description: Web 缓存投毒（Web Cache Poisoning）与缓存欺骗（Cache Deception）的检测与验证。当目标有 CDN/反向代理特征（Age/X-Cache/X-Via 头、cloudflare 等）、响应头与参数被回显进页面、或登录后的敏感接口可被带路径后缀请求时加载本技能。
---

# 缓存投毒（Web Cache Poisoning / Deception）

在**已授权**前提下验证「攻击者能把恶意内容写进共享缓存，投毒其他用户」或「缓存键差异导致他人敏感页被缓存并被自己读取」。投毒验证全程用自证标记，验证完等待缓存自然过期（或按平台允许的方式请求失效）。

---

## 边界与禁止

| 范围 | 允许 | 禁止 |
|---|---|---|
| **投毒对象** | 目标站点上**访问量低的冷门路径**（避免真实用户大面积命中） | 对首页/热门路径投毒；对共享 CDN 全局键投毒大量用户 |
| **载荷** | 自证标记（无外链、无 JS 加载） | 真实钓鱼/跳转内容 |
| **欺骗** | 对**自己的**敏感页做路径后缀欺骗并读取 | 诱导/读取真实用户的缓存条目 |
| **清理** | 等待过期；记录投毒路径与预计过期时间 | 恶意刷失效接口 |

**一句话**：投毒验证追求「一次命中缓存 + 自证标记可见」；把对真实用户的影响面压到接近零是本技能的红线。

---

## 分 Phase 方法论

### Phase 0 — 缓存识别

- 响应头指纹：Age、X-Cache（HIT/MISS）、X-Via/X-Served-By、CF-Cache-Status、Cache-Control/CDN 指纹（traffic_search 直接看）。
- 键行为探测：对同一 URL 两次请求比对 Age 递增/头差异，确认「哪些路径可缓存」。
- 产出：可缓存路径清单 + 缓存判定头特征。

### Phase 1 — 非键输入发现（unkeyed input）

1. 参数 cloaking：同参数以 body/GET 复用（.cl? 部分实现键只看一处）。
2. 头注入：X-Forwarded-Host / X-Forwarded-Scheme / X-Forwarded-Port / X-Original-URL / X-Rewrite-URL——把自证标记放头值，看是否回显进响应（如 Location、生成的资源链接、页面正文）。
3. Fat GET：GET 带 body；JSON 参数在 GET body 是否生效。
- 判定：**回显进响应 + 该响应可被缓存（Age/X-Cache HIT）** → 投毒候选。

### Phase 2 — 投毒验证（冷路径 + 自证标记）

1. 选冷门可缓存路径，把自证标记注入非键输入，请求 1 次写入缓存。
2. 换「无该头的普通客户端」（curl 不带头）请求同 URL → 响应含自证标记 → **投毒成立**。
3. 进一步验证可利用级：若标记位在可执行上下文（script src/Location），按 xss-exploit 的执行标准升级验证，但只留自证内容。
4. Web Cache Deception：对自己的 /settings /profile 等敏感页加可缓存后缀（/settings/nonexistent.css），看响应是否被缓存（X-Cache HIT）且**无认证可读**——只对自己的账号验证。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=web-cache-poisoning / cache-deception；evidence=键行为 + 回显证明 + 二次无头请求命中；记录投毒路径与缓存 TTL（等过期即自然清理）。
- deception 类注明「仅以测试账号验证」。

---

## 与平台工具的契约

| 工具 | 用在哪 | 用法 |
|---|---|---|
| traffic_search / traffic_get | Phase 0–2 | 缓存头指纹、二次请求核对 |
| record_fact | Phase 1 | 非键输入发现清单 |
| report_finding | Phase 3 | 二次无头命中才报；绑 traffic_refs |

---

## 完成定义

- [ ] 缓存识别有头证据；非键输入清单有回显证明
- [ ] 每个投毒结论都有**二次无头命中**记录（第一次回显不算投毒成立）
- [ ] 投毒只在冷路径、自证标记、1 次写入；deception 只用自己的账号
- [ ] 二次无头请求命中记录 + TTL/过期说明
- [ ] report_finding 落地并绑 traffic_refs（或说明未绑定原因）

---

## 脚本与门禁

- scripts/cache_poison_probe.py：缓存存在 → 非键输入回显 → **二次无头命中**（真正的投毒证据）→ 不可缓存基线，四段判定。**复制到 OUTDIR 改**：低频路径、非键输入头名、标记串。
- 以手写请求为主（头注入矩阵见 reference）；回连用 ssrf-exploit/scripts/callback_server.py。
- 不对热路径投毒；单路径投毒次数 ≤3。
- reference.md：头注入矩阵、键行为判别、deception 细节。
