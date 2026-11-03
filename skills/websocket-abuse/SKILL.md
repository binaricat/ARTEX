---
name: websocket-abuse
description: WebSocket 安全缺陷的检测与验证：跨站 WebSocket 劫持（CSWSH，握手不校验 Origin）、消息层鉴权缺失（握手后不校验频道/对象归属）、协议层问题（无掩码校验、帧长度滥用）。当目标有实时功能（聊天/通知/协同/行情）时加载本技能。
---

# WebSocket 滥用（CSWSH 与消息层越权）

在**已授权**前提下验证此类缺陷。全部验证使用自证标记，不触碰真实用户数据。

---

## 边界与禁止

| 范围 | 允许 | 禁止 |
|---|---|---|
| **对象** | 授权范围内目标的 WebSocket 端点 | 未授权服务；第三方实时平台 |
| **会话** | 用**自己的测试账号**建立连接并验证 | 劫持/读取真实用户的实时会话 |
| **载荷** | 订阅自己的频道、伪造 Origin 头 | 向他人频道注入消息、破坏实时数据 |
| **收尾** | 断开连接，记录握手与消息序列 | 长连接挂留、心跳刷量 |

**一句话**：证明「跨站可建连」「消息层不校验归属」即停；不读取他人真实数据。

---

## 分 Phase 方法论

### Phase 0 — 端点与协议测绘

1. 找 WS 端点：页面 JS 里的 `new WebSocket(...)`、`ws://`/`wss://` 字面量；traffic_search 抓 101 Switching Protocols。
2. 记录握手细节：是否要求 Cookie/Token 子协议、有无 Origin 校验、Sec-WebSocket-Protocol 协商了哪些子协议。
3. 记录消息协议：首帧（welcome/hello）、请求-响应型操作名（subscribe/send/…）、心跳格式。
- 产出：WS 端点清单 + 握手特征 + 消息协议草案。

### Phase 1 — CSWSH 探测（握手层）

1. 用**伪造的 Origin**（自证域）发起握手，带上自己账号的会话 Cookie。
2. 若返回 101 → 服务端不校验 Origin：任意站点都能以受害者身份建连（浏览器不会对 WS 施加同源策略）。
3. 对照实验：换回合法 Origin 应同样成功；换安全端应 403。
- 判定：伪造 Origin 建连成功且能完成一条业务消息 → CSWSH 成立。

### Phase 2 — 消息层越权（鉴权只在握手做一次）

1. 握手用自己账号，然后订阅/请求**他人**对象（`subscribe user:admin`、`get order 1002`）。
2. 若返回他人数据 → 消息层不校验归属（IDOR 的实时版本）。
3. 检查写方向：能否向他人的频道/房间发消息（只验证到「服务端接受」为准，不实际投递有害内容）。
- 这条最常被漏：握手鉴权完备，但每条消息不再校验，等于把关口放在了错误的层。

### Phase 3 — 上报与收尾

- report_finding：vulnclass=websocket-abuse（CSWSH 类可标 csrf）；evidence=握手状态行 + 越权订阅响应 + 安全端对照。
- 记录受影响端点与操作名（修复验证要用）。

---

## 完成定义

- [ ] 每个缺陷有判定证据（握手状态行 / 订阅响应内容），非猜测
- [ ] 有安全端或正常路径基线对照，证明判别不是恒真
- [ ] report_finding 已提交：vulnclass、证据、复现的握手与消息序列
- [ ] 靶场自证：`python tools/selftest/harness.py` 的 ws_probe 检查 PASS

---

## 与平台工具的契约

- **traffic_search**：找 101 升级请求与 WS 帧（若采集层记录了帧）。
- **Bash**：`python3 skills/websocket-abuse/scripts/ws_probe.py -u ws://<host:port> --origin <自证域> --out <目录>`（手写 RFC6455，自动跑 CSWSH / 消息层越权 / 两条安全端基线）。
- **record_fact**：记录 WS 端点、消息协议草案、可用于链式利用的实时操作。
- **report_finding**：附 report.json（含基线对照）。
