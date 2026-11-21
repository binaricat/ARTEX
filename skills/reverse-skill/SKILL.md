---
name: reverse-skill
description: # reverse-skill — 平台无关项目入口
本仓库是一个**安全任务技能路由包**（逆向工程 / 渗透测试 / 安全分析）。`RULES.md` 是行为链唯一真相源。
## 路由
用户任务命中安全/逆向关键词时：
1. `skills/MASTER-ROUTING.md` 或平台对应入口 → PRIMARY：
   - Windows：`powershell -NoProfile -ExecutionPolicy Bypass -File skills/scripts/master-route.ps1 -Hint "<任务>"`
   - Linux / macOS / Kali：`bash skills/scripts/master-route.sh --hint "<任务>"`
2. 歧义时读 `skills/routing.md` 全矩阵（三轴：目标类型 / 用户意图 / 工具链）
3. 路由规则唯一事实源：`skills/config/routing.json`（改路由只改这里）
## 授权门禁（硬性）
- 对任何目标动手前，按平台初始化当前分析项目的 `work/<case>/scope.md`：
  - Windows：`powershell -File skills/scripts/case-init.ps1 -Hint "<任务>"`
  - Linux / macOS / Kali：`bash skills/scripts/case-init.sh --hint "<任务>"`
- 本地离线样本可使用 `offline-sample` preset；`auth.status=granted` + 明确 sample 才可进入 ACT。
- `auth.status=granted` + 合法 `network_profile` / offline sample 就绪前**禁止 ACT**；`case-guard --force` / `-Force` 不得绕过这个硬门。
- 证据链：`skills/ops/evidence-finding-path.md`；角色：`skills/ops/role-map.md`
## 首次运行
`skills/tool-index.md` 是 gitignored 的生成文件，首次使用前按平台运行：
```text
Windows: powershell -NoProfile -ExecutionPolicy Bypass -File skills/scripts/refresh-tool-index.ps1
Linux / macOS: bash skills/scripts/refresh-tool-index.sh
Kali: bash kali/scripts/refresh-tool-index.sh
```
缺工具 → 使用同平台 bootstrap：Windows `skills/scripts/bootstrap-reverse.ps1`；Linux / macOS `skills/scripts/bootstrap-reverse.sh`；Kali `kali/scripts/bootstrap-reverse.sh`（清单能力，禁止猜路径）。
## 测试（改动后必跑）
```text
Windows / PowerShell（路由回归读取 routing-benchmark.json）：
  powershell -NoProfile -ExecutionPolicy Bypass -File skills/scripts/test-routing.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File skills/scripts/verify-routing-coherence.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File skills/scripts/smoke.ps1
Linux / macOS routing parity: 
  bash skills/scripts/test-routing.sh
  bash skills/scripts/test-bootstrap-manifest.sh
```
## 客户端边界
- 路由核心、测试和工具清单必须与具体 AI 客户端解耦。
- Claude Code、Codex、Cursor、OpenCode 等客户端只能通过各自适配层接入，不得成为仓库默认身份或核心配置依赖。
- `skills/INDEX.md` 由 `extract-summaries.ps1` 从全部 `SKILL.md` 动态生成，不硬编码客户端或模块数量。
mcps: ScopeSentry
---
## reverse-skill

<!-- Describe step-by-step instructions in Markdown. -->

1. 移动 API 面提取（APK/IPA → 端点与密钥材料）：反编译（jadx / apktool）后从字符串常量、okhttp/retrofit 注解、hosts/BaseUrl 提取 API 端点清单，连同硬编码的 API key / 签名盐（只记形态与前 4 位，明文不落报告）。端点清单 **insert_assets** 交给 api-recon 建资产，后续测试按总纲路由（这些端点通常缺 Web 防护，是 IDOR/注入高发面）。
2. 证书绑定（pinning）判别：仅做**存在性**判别（连接被拒/握手失败特征），绕过实施（frida unpinning）仅限本地离线样本与明确授权的测试设备。
3. 客户端本地存储敏感信息判别：SharedPreferences/MMKV/Keychain 里的 token 与凭据（脱敏记录存在性与形态）。
4. 路由与门禁遵守本文件上方 RULES：动手前先 case-init 建 scope，auth 未 granted 不得 ACT。
