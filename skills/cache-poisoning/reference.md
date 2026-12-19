# cache-poisoning reference

## A. 非键输入注入矩阵

| 输入位 | 常见生效场景 | 回显位置 |
|---|---|---|
| X-Forwarded-Host | 资源链接/重定向/邮件链接生成 | 页面 src、Location |
| X-Forwarded-Scheme | 强制 https 站点降级 http 重定向 | Location |
| X-Original-URL / X-Rewrite-URL | 前端代理改写类 | 路由内容错位 |
| Fat GET / body 参数 | 罕见实现 | 页面正文 |
| 归一化差异（路径分号/编码） | 缓存键与源站解析不一致 | 错位内容 |

## B. 判定顺序（避免把回显当投毒）

1. 回显证明：带头请求 → 标记出现在响应。
2. 键确认：该响应可缓存（Age 出现/X-Cache MISS→HIT）。
3. 投毒确认：**不带头**的第二次请求仍含标记。
4. 影响面：确认缓存键不含任何个体标识（否则只毒到自己）。

## C. Web Cache Deception 细节

- 路径后缀：/profile/nonexistent.css、;.js、%0a.css 按实现逐试。
- 成功判据：带自己会话请求后 HIT；**无会话**请求同 URL 返回自己敏感页片段。
- 只验证自己的账号；截图中敏感字段脱敏。

## D. 与其他技能衔接

- 标记位可执行 → 按 xss-exploit 标准升级（仍自证内容）。
- 投毒到登录页 → 可做凭据收集面验证（仅自证，不真实收集）——需要回 attack-playbook 说明目的。
