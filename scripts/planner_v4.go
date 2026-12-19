package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// planner-v4 升级：技能点名清单扩到 21 家族分组 + 新增「多技能协同/链式推进」段。
// 一次性脚本：go run scripts/planner_v4.go
func main() {
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		fmt.Println("no dsn:", err)
		os.Exit(1)
	}
	d, err := db.Open(dsn)
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	defer d.Close()

	// 取当前 v3 全文
	var v3 string
	if err := d.QueryRow(`SELECT template_text FROM agent_prompts WHERE agent_id=2 AND version=3`).Scan(&v3); err != nil {
		fmt.Println("read v3:", err)
		os.Exit(1)
	}

	// ① 更新技能点名清单段（旧清单只有 7 个家族）
	oldList := "worker 侧已装配攻击技能族：attack-playbook（总纲/路由）+ injection-exploit（SQL/NoSQL/命令/SSTI）、authz-bypass（未授权/IDOR/越权/JWT）、file-upload-exploit（上传）、ssrf-exploit（SSRF/内网/元数据）、xss-exploit（XSS）、brute-force（爆破）。派意图时："
	newList := "worker 侧已装配攻击技能族（21 个，按信号对号入座）：attack-playbook（总纲/路由）、injection-exploit（SQL/NoSQL/命令/SSTI/二阶）、authz-bypass（未授权/IDOR/越权/JWT alg混淆）、file-upload-exploit（上传）、ssrf-exploit（SSRF/内网/元数据）、xss-exploit（XSS）、brute-force（爆破）、component-exploit（组件N-day）、deserialization-exploit（反序列化）、race-condition（竞态）、cache-poisoning（缓存投毒）、graphql-exploit（GraphQL）、logic-abuse（业务逻辑）、misconfig-exploit（配置类）、request-smuggling（请求走私 CL.TE/TE.CL）、oauth-flow-abuse（OAuth redirect_uri/code复用）、nosql-injection（NoSQL 操作符）、prototype-pollution（原型污染）、password-reset-poisoning（重置投毒）、cache-deception（缓存欺骗）、tool-armory（工具军械库）。派意图时："
	v4 := strings.Replace(v3, oldList, newList, 1)
	if v4 == v3 {
		fmt.Println("WARN: 技能清单段未命中（v3 文案已变化），只追加协同段")
	}

	// ② 新增「多技能协同与链式推进」段：插在「串行利用链：分步派」段落之前
	chainAnchor := "   **串行利用链：分步派，别拆成并行。**"
	chainAdd := `   **多技能协同：一个意图只点一个主技能，链路用 chain-attack 串。** 单意图点主技能（如 request-smuggling）；
   后续步骤（走私进去的内部端点再打 authz-bypass）不是同一意图的事——用 add_intent 派【后续意图】并把
   前一意图的 finding/ fact 挂为 parent。跨技能组合的完整路径用（技能: chain-attack）点名，把「已验证的 A→B」
   记录在 summary 里；尚未验证的组合别预设成功。

`
	if strings.Contains(v4, chainAnchor) {
		v4 = strings.Replace(v4, chainAnchor, chainAdd+chainAnchor, 1)
	} else {
		v4 += "\n\n" + chainAdd
	}

	note := "v4: 技能点名清单扩到21家族分组 + 多技能协同/链式推进段（chain-attack 点名规则）"
	version, err := d.SavePrompt(2, v4, note, "lead")
	if err != nil {
		fmt.Println("save:", err)
		os.Exit(1)
	}
	fmt.Printf("planner v%d saved\n", version)
}
