---
name: attack-playbook
description: 渗透测试攻击总纲与技能路由。侦察（api-recon 等）产出资产/端点后，用它把攻击面分类、组合成 2–3 条机理不同的路线，并路由到具体攻击技能（覆盖注入、路径穿越、越权、会话生命周期、上传、SSRF、XSS、爆破/限流/撞库/验证码、CSRF、组件 N-day、反序列化、竞态、缓存投毒、GraphQL、业务逻辑与支付链、敏感信息泄露，证据可组合时转 chain-attack 编排利用链）。不确定该用哪个攻击技能、或任务开局需要从资产库铺路线时，加载本技能。
---

# 攻击总纲（Attack Playbook）

在**已授权**前提下，把侦察产出的资产/端点转成**可执行的攻击路线组合**，并为每条路线挂上正确的具体攻击技能。本技能是「路由器 + 纪律」，不亲自打——具体利用由对应技能承接。

---

## 边界与禁止（全技能族共用，具体技能另有细化）

| 范围 | 允许 | 禁止 |
|---|---|---|
| **目标** | 授权范围内（公司 scope / 任务 scope）的资产与端点 | 范围外目标一律不碰；顺带发现的范围外资产只登记不测试 |
| **操作** | 注入探测、越权验证、上传验证、SSRF 探测、XSS 触发、限速爆破 | 删除/篡改业务数据、DoS / 资源耗尽、批量导出敏感数据、加密勒索式行为、持久化驻留 |
| **验证** | 拿到可复现证据（请求/响应、命令输出）即 report_finding | 用版本号/CVE 命中、"看起来可注入"替代实际触发 |
| **深水区** | 已知组件漏洞按「版本比对→定向验证」推进 | 对反序列化/RCE 链做破坏性 gadget 硬打（先找无害验证路径，如 DNS/时间/计算型探针） |

**一句话**：目标是**可复现的漏洞证据**，不是破坏。任何不可逆动作（写、删、改他人数据）必须有明确验证收益且无更弱替代；拿不准就用只读/时间型/计算型探针代替。

### 与拦截审批的关系

平台对高危工具调用有模型/规则审查与人工审批（intercept）。**等待审批 ≠ 拒绝**：提交后在等待期推进其他路线，不要空转重试同一调用；被拒的调用记录原因，换更弱破坏性的替代手段。

---

## 输入：从侦察到攻击的交接

攻击的原料来自平台资产库与流量记录，动手前先拉齐：

1. **list_assets**：按任务范围拉端点（endpoint）、参数（parameter）、服务/指纹（service/tech）、凭据（credential）资产。api-recon 的产出（insert_assets 写入的 endpoint + props 里的方法/参数/鉴权标注）就在这里。
2. **traffic_search / traffic_get**：复看真实请求/响应——参数真实形态、错误页风格、鉴权头形态，比猜更准。
3. **list_findings**：避免重复上报；已有 finding 常暗示新路线（如已确认 XSS 的站点，存储点可能连成链）。

侦察没做完（端点/参数清单残缺）不要硬打：先回 api-recon 补面，或用 brute-force 的目录/参数爆破补盲区。

---

## 攻击面分类 → 路线组合

按资产清单里的**信号**归类攻击面，每类挂一个具体技能：

| 攻击面 | 信号（在资产/流量里找什么） | 承接技能 |
|---|---|---|
| **注入类** | 参数值回显进 SQL 错误、查询结果排序/过滤位；模板渲染痕迹（{{7*7}}）；命令执行回显或时间差 | injection-exploit |
| **注入深度** | 判别阳性后需证明读取深度：无报错回显（统一错误页/异步接口）、排序位 sort 参数、JSON body 里的值、带关键字黑名单的过滤 | injection-exploit（深度专项：盲注逐位 / UNION / 堆叠 / ORDER BY 翻转 / 时间差 / WAF 绕过 / JSON 内嵌） |
| **路径穿越** | 带 file/path/name/doc/filename 参数且返回文件内容的接口：下载附件、预览原图、导出对账单、读取配置 | injection-exploit（路径穿越专项） |
| **XXE / 头注入 / CSV 注入** | 接收 XML 的导入/解析接口（DTD 外部实体）；重定向 next / Location / Set-Cookie 类参数（%0d%0a 拆响应头）；后台把用户提交内容导出成 CSV（= + - @ 开头单元格） | injection-exploit（XXE / CRLF / CSV 专项） |
| **认证/授权** | 带 id/uid/orderId/userId 的已认证端点；多角色/多租户；JWT/自签 session；管理端点在前端路由泄露；登录/登出/改密接口 | authz-bypass |
| **文件上传** | upload/import/attach/avatar 端点、multipart 请求、文件类型提示 | file-upload-exploit |
| **SSRF** | url/fetch/proxy/imageUrl/webhook/callback 类参数、HTML 转 PDF、导入远程文件 | ssrf-exploit |
| **XSS** | 输入值回显进 HTML/属性/JS 上下文；富文本/评论/昵称/评价/晒单/私信类存储点（存储型：该字段出现的所有页面）；页面脚本读取 location.hash/search 后写入 innerHTML（DOM 型） | xss-exploit |
| **认证暴力面** | 登录/注册/找回/验证码端点；无目录清单；接口参数枚举盲区；登录失败是否有次数限制、对存在与不存在的账号响应是否一致 | brute-force |
| **已知组件/中间件** | 指纹资产（组件+版本）、管理后台路径（/druid /nacos /actuator /jenkins）、特征响应头/Cookie | component-exploit |
| **反序列化** | rememberMe/ViewState、aced0005(rO0AB)/O:/gASV 序列化痕迹 | deserialization-exploit |
| **竞态** | 兑换/提现/领取/投票/库存等「先查后写」的有状态写端点 | race-condition |
| **缓存** | Age/X-Cache 等 CDN/代理指纹；输入回显进可缓存响应 | cache-poisoning |
| **GraphQL** | /graphql /graphiql 端点、query/variables 请求形态 | graphql-exploit |
| **业务逻辑** | 复杂业务流程（电商/金融/SAAS）：金额/状态机/兑换/审批/验证码 | logic-abuse |
| **支付链** | 下单/结算页（隐藏价格字段、下单请求携带金额）/支付状态查询/回调通知（notify/webhook）/成功页/发货/卡密接口 | logic-abuse（支付专章 P0–P5） |
| **CSRF** | 基于 Cookie 会话的写端点（改密/改绑/下单/转账/地址）；Set-Cookie 无 SameSite；请求含 csrf_token 字段 | csrf-exploit |
| **可组合证据** | 已有 ≥2 条互相独立的证据，单点不足以达成目标 | chain-attack |
| **配置类缺陷 / 信息泄露** | 子域/CNAME 清单、30x 跳转、跨域 API、目录路径；登录后接口响应字段偏多（含 password_hash 类字段）；报错页带堆栈；Web 目录下的备份文件名；含敏感按钮的页面缺少 X-Frame-Options / frame-ancestors | misconfig-exploit |
| **NoSQL 注入** | JSON body 操作符形态（$ne/$gt/$regex）、Mongo 驱动错误回显、`[object Object]` 序列化痕迹 | nosql-injection |
| **OAuth/OIDC** | /authorize /token 端点、redirect_uri/state/code 参数、第三方登录回调 | oauth-flow-abuse |
| **密码重置** | forgot/reset 端点、重置链接 host 取自请求头（Host/X-Forwarded-Host） | password-reset-poisoning |
| **原型污染** | __proto__/constructor 合并参数、qs 展开形态、JSON 深拷贝/合并接口 | prototype-pollution |
| **请求走私** | 代理/网关+应用服务器前后端架构、CL 与 TE 处理差异、响应错位/超时/重复 | request-smuggling |
| **WebSocket** | ws://wss:// 端点、聊天/通知/协同/行情实时功能、握手 Origin 校验缺失 | websocket-abuse |
| **缓存欺骗** | 登录后敏感 GET 接口位于 CDN/缓存层后、可附加静态后缀 | cache-deception |
| **容器/编排面** | 6443/2375/2379/10250 端口、k8s `"kind":"Status"` 403 特征、Docker-Exposed 头、CI/运维面板链接 | container-exploit |
| **云凭据边界** | ssrf 已证元数据可读、AWS_/ALIBABA_ 类环境变量痕迹、云 SDK 配置文件 | cloud-cred-abuse（承接 ssrf-exploit 第二环） |

一个端点可能同时命中多类信号（如 /api/user/avatar?url=…&file=…）——这通常是最优先路线。

### 组合纪律

1. **先广后聚**：开局铺 **2–3 条机理不同**的路线（如"上传链打" + "越权打"），不要一头扎进第一个好打的点。
2. **每条路线一项 TodoWrite**，标注攻击面、锚点资产（endpoint id）、承接技能、当前状态（推进/封锁/待审批）。
3. **优先级 = 离目标距离 × 代价**：RCE 类 > 认证绕过 > 敏感数据读取 > XSS 反射单点。前置已满足的路线先动手。
4. **串行利用链**：后一步依赖前一步真实产出的（如 SSRF 拿到云凭据 → 用凭据访问内网），一步步来，别假想前置。
5. **封锁规则**：受阻不等于死路——换编码/方法/参数把该技能内的合理手段走完再判封锁；封锁后只有出现**材料性新机理**才重开，且要说清这次和上次不同在哪。
6. **链的转折点**：当已有 ≥2 条互相独立的证据、且单点不足以达成目标时，加载 **chain-attack** 做利用链编排——组合候选基于真实证据、缺口显式派意图，别硬凑。

---

## 执行循环

```
Phase 0 授权确认 + 拉资产（list_assets / traffic_search）
  → Phase 1 攻击面分类 → 2–3 条路线入 TodoWrite
  → Phase 2 逐路线执行：加载对应具体技能 → 按其 Phase 推进 → 产出即落地（insert_assets / report_finding / record_fact）
  → Phase 3 回总纲更新路线状态：出结果（正向/封锁）就切下一条，新事实催生新方向就补进组合
  → Phase 4 收尾：目标达成或路线探尽 → 停止探测，汇总结论
```

**Phase 2 的执行单元是 worker / pentest agent 自己**：加载具体技能后严格按该技能的 Phase 与门禁走，不要把两个技能的流程交叉着跑。

---

## 完成定义

全部满足方可声称本轮攻击推进完成：

- [ ] 资产库中的端点已按攻击面分类，每类路线有明确状态（推进/封锁/待审批）
- [ ] 至少 2 条机理不同的路线被实际推进过（或目标已提前达成）
- [ ] 每个确认的漏洞都有 report_finding 落地，证据可复现（请求/响应或命令输出），HTTP 漏洞已绑 traffic_refs
- [ ] 新发现的资产（子域/端点/凭据/内网主机）已 insert_assets
- [ ] 封锁路线都有"走完了什么手段"的记录，而非单次失败即弃
- [ ] 收尾总结讲清：达成了什么、各路线结论、确认漏洞清单、封锁原因

---

## 新增攻击技能的约定（供 create_skill / 手工建目录）

攻击技能族遵循统一结构，新增技能照此办理：

1. **目录**：skills/<name>/，name 用小写-连字符，SKILL.md 必需，reference.md（payload/方言速查）与 scripts/（Python3 stdlib-only 参考模板）可选。
2. **frontmatter**：name 与目录同名；description 写清**何时加载**（触发条件 + 覆盖的攻击面），这是 agent 决定加载的唯一依据。
3. **必含章节**：边界与禁止（允许/禁止表 + 与总纲一致的红线）、分 Phase 方法论（前项未完成不进下一项）、完成定义 checklist、与平台工具的契约（insert_assets / report_finding / traffic_refs / record_fact）。
4. **脚本门禁**：scripts/ 仅为参考模板，复制到 OUTDIR 按目标改后运行，禁止直接跑原版当最终结果；脚本必须限速、可中断、默认保守并发。
5. **总纲登记**：新建技能要在上表登记一行（攻击面 / 信号 / 技能名），保持路由表完整。
