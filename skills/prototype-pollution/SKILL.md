---
name: prototype-pollution
description: JavaScript 原型污染（__proto__/constructor.prototype 无守卫合并）的检测与验证，含 client-side（DOM 污染到 XSS sink）与 server-side（Node 污染到 RCE 路径）。当目标有 JSON 合并/深拷贝/查询参数对象化（qs 的 allowPrototypes）特征时加载本技能。
---

# 原型污染（Prototype Pollution）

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

### Phase 0 — 污染面识别

1. 找「用户输入变成对象键」的位置：JSON body 的深合并（merge/update/deepCopy）、查询参数反序列化、YAML/表单对象化。
2. client-side：页面对 location.hash/search 的解析（dom 污染入口）。
3. 产出：合并入口清单 + 污染传播候选（什么对象会被后续读取）。

### Phase 1 — 污染探测（无副作用键）

1. 提交 `{"__proto__": {"pprobe": "<自证标记>"}}`（及 constructor.prototype 变体、`__proto__.pprobe` 路径式）。
2. 验证污染落点：
   - server-side：找一个「读取缺省配置/新对象属性」的端点，看自证键是否出现（新对象继承了污染键）。
   - client-side：观察页面上 `({}).pprobe` 类回显（结合 xss-exploit 的执行验证标准）。
- 判定：自证键在任何「未被直接赋值的对象」上可读 → 污染成立。

### Phase 2 — 影响验证（选安全的 sink）

1. server-side 常见可证明 sink（按风险从低到高，只到授权允许的层级）：
   - 配置缺省键（isAdmin/status 显示类）
   - 模板/选项注入（只让自证标记出现在响应里）
   - RCE 类 sink（child_process options、路径类）——**仅在书面授权明确允许 RCE 验证时**，且只弹自证标记（id/hostname）。
2. client-side：污染 DOM XSS sink（只留自证 alert/console 标记）。
- 禁止污染会破坏其它用户会话的全局状态（如生产环境的会话对象）。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=prototype-pollution；evidence=污染请求 + 自证键出现在新对象/响应的证明 + 使用的 sink。
- 若污染了服务端可变状态，等待进程重启/按平台允许的方式复位，并记录。

---

## 完成定义

- [ ] 每个发现的缺陷有明确的**判定证据**（响应/报错/状态差异，非猜测）
- [ ] 有基线对照（正常请求的行为，用于对比证明是"绕过"而非"本来如此"）
- [ ] report_finding 已提交：vulnclass、判定证据、复现请求序列
- [ ] 若与其它缺陷构成链（如越权+走私），在 chain-attack 方法论下记录组合
- [ ] 靶场自证：`python tools/selftest/harness.py` 对应检查项 PASS

---

## 与平台工具的契约

- **Bash**：`python3 skills/prototype-pollution/scripts/pollution_probe.py -u <base> --out <目录>`（基线→污染→验证三步自动对照）。
- **WebFetch/Bash**：client-side 污染入口（hash 参数）的手工验证。
- **record_fact**：记录合并入口与污染传播链。
- **report_finding**：附 report.json（含基线对照证据）。
