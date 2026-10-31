# chain-attack reference

## A. 常用链配方（起点 → 终点，每环标承接技能）

| # | 链 | 环节 |
|---|---|---|
| 1 | SSRF → 云接管 | ssrf-exploit（元数据）→ 凭据存在性 → （回总纲）内网/云 API 面 |
| 2 | SSRF → 内网 Redis | ssrf-exploit（内网探测）→ Redis 未授权（component-exploit）→ 会话/配置读取证据 |
| 3 | SQLi → 后台接管 | injection-exploit（读配置表）→ 凭据 → authz-bypass（登录+越权复核） |
| 4 | 越权 → RCE | authz-bypass（低权→上传端点可达）→ file-upload-exploit（解析验证） |
| 5 | 未授权管理面 → 全域 | brute-force（目录发现）→ component-exploit（管理台已知洞）→ 影响量化 |
| 6 | XSS → 接管 | xss-exploit（自证执行）→ 会话面评估（授权内验证触达）→ 影响说明 |
| 7 | 缓存投毒 → 持久 XSS | cache-poisoning（投毒成立）→ xss-exploit（标记位执行）→ 影响面说明 |
| 8 | 逻辑缺陷 → 免费权益 | logic-abuse（非法转移）→ race-condition（并发放大）→ 影响量化 |
| 9 | 反序列化 → RCE | deserialization-exploit（可达→RCE 面）→ 最小证据（hostname）→ 影响量化 |
| 10 | GraphQL → 横向 | graphql-exploit（schema 泄露）→ 内部字段/端点 → authz-bypass（对象级越权） |
| 11 | N-day → 横向 | component-exploit（触发成功）→ 读到的内网/凭据 → insert_assets → 新路线 |
| 12 | LFI → 代码执行 | injection-exploit（路径穿越读文件）→ 日志/session/config 证据 → 配合上传/包含点 |

## B. 影响量化口径（链的"含金量"）

- 终点对齐任务目标（flag/目标数据/权限边界）→ 直接判达标证据。
- 终点只到「可达/可见」→ 如实说明差几环、缺什么前置（缺口也写进 finding）。
- 永远回答「最坏情况下攻击者能做什么、影响谁」——用已证环节推，不用臆测环节推。

## C. 链叙述模板（finding evidence 用）

```
目标: <任务目标>
链: [1] ssrf 到元数据（finding#12）→ [2] 读到 role 名与临时凭据存在（fact#88）→ [3] 内网 API 可达（fact#91，凭据未实际使用）
最短复现: 请求1（ssrf 探针）→ 请求2（读 role）→ 请求3（内网 API 探针）
最脆弱一环: [1] 元数据访问未限制 → 建议加 IMDSv2 强制与出口审计
残留状态: 无（全程只读探针）
```

## D. 纪律

- 每环只用已确认证据起链；「应该能通」的组合先进 record_fact，不是事实。
- 链上任何一环需要破坏性动作才能继续 → 停，回总纲重排（写明卡点）。
- 链的终点超出任务授权范围 → 一律停，只登记证据不推进。
