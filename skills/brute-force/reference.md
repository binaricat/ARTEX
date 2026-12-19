# brute-force reference

## A. 字典构造策略

| 场景 | 字典 |
|---|---|
| 目录 | 标准 mini 字典（数百条）+ 方言字典（api-recon routes/api 前缀 × 常见后缀组合） |
| 登录口令 | top100 通用弱口令 + 目标组合（公司名/域名/年份/季度/@符号变体） |
| 参数值 | 从前端 JS 的枚举 options 提取（api-recon 参数逆向产物） |
| JWT 密钥 | 常见弱密钥 ≤1000：secret、password、123456、key、应用名、域名、空串 |

方言字典构造示例（Bash）：

```
cut -d/ -f2 recon/routes.txt | sort -u | head -40      # 取路径段
for p in admin manage api internal test; do for s in $(cat segs.txt); do echo "/$p/$s"; done; done
```

## B. 判定口径

- 目录命中：状态 200/301/302/403 且**指纹 ≠ 404 基线**（403 也算存在——有控制但可达）。
- 软 404：200 但为统一错误页 → 按响应长度聚类/指纹排除。
- 登录成功：跳转 Location 变化 / Set-Cookie 出现 / 响应体差异（先拿测试账号校准）。
- 锁定特征：403/429 阶跃、延迟陡增、响应新增 captcha/verify 字段、Set-Cookie 出现风控标。

## C. 速率与止损

- login 默认 5 req/s；path 默认 10 req/s；出现任一锁定特征**立即停**。
- 同一端点重复跑需有材料性新字典/新假设；被人工审批拒绝的形态不原样重试。

## D. 与其他技能的衔接

- 目录命中 admin/ 端点 → authz-bypass（垂直越权/未授权）。
- ID 枚举与 authz-bypass 的 IDOR 矩阵共用 ID 清单。
- 命中的口令/密钥 → insert_assets 登记 credential 资产；使用范围仍受各技能写操作红线约束。
