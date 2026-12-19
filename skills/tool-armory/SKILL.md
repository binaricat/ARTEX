---
name: tool-armory
description: 宿主机已装安全工具的使用指引与纪律：nuclei（N-day 模板验证）、ffuf（目录/参数模糊）、sqlmap（SQLi 深度利用）。当任务需要对授权目标做模板化 N-day 验证、目录模糊、或 SQLi 深度利用时，先读本技能拿路径与红线，再回到对应攻击技能执行。
---

# 工具军械库（Tool Armory）

宿主机预装的三件工具是攻击技能族的加速器，不是替代品：**技能内的 stdlib 探针仍是判定标准**，工具只在「吞吐/深度」有明确收益时使用。所有工具仅对授权范围目标使用，速率与破坏性约束沿用各攻击技能的红线。

## 已装工具与调用方式（Bash 直接可用）

| 工具 | 路径 | 定位 | 对应技能 |
|---|---|---|---|
| nuclei v3.11.1 | tools/bin/nuclei/nuclei.exe | 模板化 N-day 验证（大吞吐） | component-exploit |
| ffuf v2.3.0 | tools/bin/ffuf/ffuf.exe | 目录/参数/头模糊 | brute-force |
| sqlmap 1.10.x | python tools/bin/sqlmap-master/sqlmap.py | SQLi 确认后的深度利用 | injection-exploit |

## nuclei 纪律（配 component-exploit）

- 模板检索优先：-tags tech 指定技术栈、-severity critical,high 过滤、-idle 不用；首次运行会自动拉模板库（网络一次），之后 -update 定期更新。
- 速率红线：-rl 20 -c 10 起步（比技能默认宽松，因为模板请求多数为 GET 指纹），目标出现 WAF/风控特征立即停。
- **判定标准不变**：nuclei 命中只是「候选」，按 component-exploit 的三段证据（指纹/触发/复现）人工复核后才可 report_finding；nuclei 输出原文存 OUTDIR 作中间证据。
- scope：-l 资产清单从 list_assets 导出（URL/端口），禁止对范围外目标跑。

## ffuf 纪律（配 brute-force）

- 用 brute-force 的「方言字典」思路，不用通用大字典直灌；-rate 10 -t 5 起步。
- 软 404 处理：-fs/-fc 过滤基线（先跑一次 zz-not-exist 拿基线）；-mc all -fr 灵活组合。
- 结果落地：-of json -o OUTDIR/ffuf.json，命中项回 brute-force 的 insert_assets 流程。

## sqlmap 纪律（配 injection-exploit）

- **前置**：只在 injection-exploit 已判别确认的注入点用（sqlmap 负责"利用深度"，不做发现——它的探测噪声比我们的探针大一个量级）。
- 保守参数：--threads=1（默认）、--risk=1 --level=1、明确 --technique（如 BEU）而非全开；**禁 --os-shell/--os-pwn**（RCE 类走技能内无害探针标准）。
- 数据读取：--current-user/--current-db/--tables 拿证据即收；**禁 --dump-all**；--dump 限单表且证据字段最小化（与拖库红线一致）。
- 会话：每目标 --flush-session；输出存 OUTDIR（sqlmap 会话目录一并保留作证据）。
- 时间型注入会拖慢目标：对 SLEEP/BENCHMARK 类 payload 用 --time-sec=3 封顶。

## 与技能族的分工

- **发现**：stdlib 探针（各攻击技能）→ 判定轻、噪声小、完全可控。
- **吞吐**：nuclei（N-day 面）/ ffuf（目录面）——命中后回技能内复核。
- **深度**：sqlmap（SQLi 利用）——确认后的读取深化。
- 任何工具输出都只是中间证据；report_finding 的证据标准始终以各攻击技能的定义为准。
