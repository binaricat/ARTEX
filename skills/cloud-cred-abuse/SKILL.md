---
name: cloud-cred-abuse
description: 云凭据泄露与滥用的无害边界验证：IMDS/环境变量/配置文件中的临时凭据存在性 → 身份只读判别（whoami/get-caller-identity）→ 权限边界证据。承接 ssrf-exploit 打到云元数据后、或 worker 运行环境出现 AWS_/ALIBABA_/OSS_ 类环境变量痕迹时的下一步。当 ssrf-exploit 已证实元数据可读、任务环境出现云 SDK 配置文件（~/.aws、/etc/profile 云凭据导出）时加载本技能。
---

# 云凭据滥用边界验证（Cloud Credential Boundary）

在**已授权**前提下，验证**已获得的云凭据能做什么**：只做身份确认与只读边界判别，把「凭据可用的权限范围」固化为证据。本技能是 ssrf-exploit 的下一环（总纲路由），**不是横向执行器**——能证明的最大权限就是证据本身。

---

## 边界与禁止

| 范围 | 允许 | 禁止 |
|---|---|---|
| **凭据获取** | 从 ssrf 已证的元数据/环境变量/配置文件读取，值**脱敏展示**（前 8 位） | 凭据明文写入 finding/report；把凭据传出任务环境 |
| **身份确认** | sts GetCallerIdentity / whoami 类只读调用（1 次） | 用凭据调任何写接口；创建资源/角色/密钥 |
| **权限边界** | 只读枚举（list-buckets / list-instances 各 1 次）判「能列/不能列」 | 全量导出资源清单；读取对象/数据库内容 |
| **元数据 v2** | IMDSv2 先 PUT 取 token 再 GET（只读路径） | 用 token 修改实例属性/角色 |
| **节奏** | 每凭据 ≤6 个只读调用，逐条记录 | 并发批量探测；对同一 API 重复调用 |

**一句话**：目标止步于「**凭据真实 + 身份可确认 + 边界可判定**」；能列出什么、不能做什么就是证据本身。横向（读桶内容、打内网）回总纲重排路线。

---

## 分 Phase 方法论

### Phase 0 — 凭据存在性锚点

- 前置：ssrf-exploit 已证元数据可读（169.254.169.254 v1/v2），或 **list_assets / record_fact** 里已有环境变量痕迹（AWS_ACCESS_KEY_ID、ALIBABA_CLOUD_ACCESS_KEY_ID 等）。
- 若凭据只在 ssrf 响应中出现过：先 record_fact 固化（脱敏），不在本阶段重新打元数据。
- 产出：凭据锚点（来源 + 类型推断 + 脱敏前缀）。

### Phase 1 — 身份确认（单次只读）

| 云 | 只读探针 | 未授权/有效判定 |
|---|---|---|
| AWS | sts GetCallerIdentity（等价 GET `/?Action=GetCallerIdentity`） | 200 返回 Account/Arn → 凭据有效 + 身份落定 |
| 阿里云 | RAM GetAccountAlias 类只读 / 直连 OSS list-buckets | 200 → 有效；SignatureDoesNotMatch/InvalidAccessKeyId → 无效 |
| 通用 OpenAPI | 提供商的 whoami/get-account 类只读端点 | 按响应判 |

**判定失败即止**：凭据无效时记录响应原文（脱敏），不再尝试其他调用。

### Phase 2 — 只读边界判别

1. **每凭据限 2 个只读枚举**：优先 `list-buckets`（对象存储边界）与实例/资源列表类（计算边界），判「可列 / 403 / 不存在」。
2. 响应里只记资源**计数与名称前缀**，不列完整清单、不读对象内容。
3. IAM 边界：若身份探针返回了附加策略信息（如 AWS GetCallerIdentity 的 Arn），记录 Arn 形态作为权限推断材料——不调 iam:ListAttachedUserPolicies 类接口（把推断留给总纲）。

### Phase 3 — 证据固化

- 证据价值排序：GetCallerIdentity 200 + 可列资源 > GetCallerIdentity 200 + 全 403 > 仅凭据存在。
- 每条证据保留：调用 API 名、HTTP 状态、响应关键字段（Account/**脱敏** Arn）；凭据本体不出现在任何报告里。
- 回总纲：可列资源 → chain-attack 评估「列出的资源对目标的价值」；全 403 → 记「凭据存在但边界收紧」收线。

### Phase 4 — 验证与上报

- 身份确认一次即有效证据；边界判别换 1 个替代只读 API 复证（如 list-buckets 换 list-objects 前缀判别）。
- report_finding：vulnclass=cloud_credential_exposure；绑 traffic_refs（ssrf 证据链时把元数据请求一并绑定）；未录制时 evidence 给完整调用/响应（脱敏）。

---

## 与平台工具的契约

| 工具 | 用在哪 | 用法 |
|---|---|---|
| list_assets / record_fact | Phase 0 | 凭据存在性锚点（继承 ssrf 证据） |
| record_fact | Phase 1–3 | 身份确认、边界判别矩阵 |
| insert_assets | Phase 3 | 确认的云账号资源面（计数与前缀） |
| report_finding | Phase 4 | 独立复现过才报；绑 traffic_refs |

---

## 完成定义

- [ ] 凭据来源与类型有锚点记录（脱敏前缀）
- [ ] 身份确认 ≤1 次、边界枚举 ≤2 次只读、无任何写调用
- [ ] 凭据明文未出现在任何 finding/fact/资产里； Arn/账号已脱敏
- [ ] 边界结论明确（可列 X 类资源 / 全 403 边界收紧）；横向材料已回总纲
- [ ] report_finding 落地并绑 traffic_refs（或说明未绑定原因）

---

## 脚本与门禁

- scripts/cred_probe.py：给定凭据（env 变量名或脱敏串+真实值经环境传入）与云类型，做身份确认 + ≤2 个只读枚举。**复制到 OUTDIR 按目标改**（endpoints、签名方式），记 CHANGES.md。
- 速率：串行 ≤6 调用；任何 4xx 即停该凭据的后续调用。
- 本探针面向靶场/自测的 mock 端点与已授权真实端点；对真实云 API 调用前必须确认授权范围覆盖该账号。
