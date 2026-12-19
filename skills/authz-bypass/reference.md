# authz-bypass reference

## A. 越权参数位速查

| 位置 | 形态 | 常见盲区 |
|---|---|---|
| 路径 | /api/order/10086 | 服务端只校验了路径存在性 |
| query | ?orderId=10086 | 列表接口校验、详情接口漏 |
| body | {"orderId":10086} | 路径校验了、body 没校验（双位都要试） |
| 批量 | {"ids":[1,2,3]} | 单对象校验、批量漏 |
| header | X-User-Id / X-Tenant-Id 自信头 | 服务端信任客户端头（直接改值） |
| GraphQL | argument 里的 id；嵌套对象 | REST 层校验了、resolver 漏 |

对象 ID 变形：自增 ID、UUID（无从猜起 → 从 A 会话的响应/引用里找 B 的对象引用，如关联单据）、稀疏 ID。

## B. 响应判定口径

- **命中**：状态 200 + 业务字段值与 A 自有对象**不同**且与对象归属一致（如 user_id、手机号尾号、金额）。
- **疑似**：200 但内容为空壳/脱敏模板 → 记 inferred，换 1 个字段更丰富的对象再试。
- **未命中**：401/403/404 或返回 A 自己的数据（服务端忽略传入 ID）——404 防枚举也算有效控制，如实记。

## C. JWT 缺陷判定表

| 缺陷 | 操作 | 确认标准 |
|---|---|---|
| alg:none | header {"alg":"none","typ":"JWT"}，payload 改 sub，签名段留空 | 服务端 200 接受重放 |
| HS256 弱密钥 | 本地用候选密钥验签（常见：secret/password/123456/应用名/空串） | 验签通过即可伪造；自验一次 GET 即收 |
| kid 路径注入 | kid=../../dev/null（空密钥）或 kid=已知可预测文件 | 服务端用该"密钥"验签通过 |
| jku/x5u 外链 | 指向自控 JWKS（授权内） | 服务端拉外部 JWKS 验签通过 |
| 过期不校验 | exp 改成过去时间重放 | 仍 200 |

伪造 token 的使用纪律：只对**只读端点**自验一次；伪造管理员 token 做写操作默认禁止。

## D. 会话缺陷行为表

- 登出后重放旧 token：仍有效 → 登出不失效。
- 登录前预置会话值，登录后值不变 → 会话固定（需授权内验证）。
- JWT 在多端点/子域复用且 aud 无校验 → 作用域过宽。
- 同时多会话并存且互踢策略缺失 → 记录为低危事实。

## E. 与其他技能的衔接

- 对象 ID 无法枚举（UUID）→ 回 attack-playbook，换 brute-force 的参数位枚举或 injection 读表。
- 发现 admin API 集合 → insert_assets 登记，开垂直越权路线。
- JWT 可伪造 → 把「可伪造身份」记 record_fact，回总纲评估以伪造身份能开哪些新路线（仍受写操作红线约束）。


## F. JWT 深化（靶场已覆盖 alg:none，这里扩展）

| 变体 | 载荷构造 | 判定 |
|---|---|---|
| alg=none / none 变体 | header 的 alg 置 none/None/NONE，去掉签名段 | whoami 类端点接受伪造 claims |
| HS/RS 混淆 | 服务端用 RSA 公钥当 HMAC 密钥：用公钥文件字节作 HS256 密钥签名 | 签名校验通过（说明 verify 算法跟随 header） |
| kid 注入 | `kid: "../../dev/null"`（空密钥）或 `kid: "x' UNION...`（后端拼 SQL 时） | 响应差异 / 报错回显 |
| jku/x5u 外链 | jku 指向自证域的 JWKS（自证域 = 自己控制的静态文件） | 伪造 token 被接受 |
| 弱密钥 | rockyou Top1000 对 HS256 离线碰撞（hashcat/john，仅授权内） | 恢复出密钥即可伪造任意 claims |

- 靶场对应：range.py /api/whoami（alg=none 可过）——harness 检查项 range-jwt-none。
- 判别注意：none 变体要同时试 "none"/"None"/"NONE"/空串；混淆只在公钥可获取（/jwks.json 等公开端点）时测。

