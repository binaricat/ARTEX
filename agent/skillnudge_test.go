package agent

import (
	"strings"
	"testing"
)

func TestHasSkillMarker(t *testing.T) {
	cases := map[string]bool{
		"探 act22 兑换提交侧（技能: logic-abuse）":        true,
		"接 #4669 step3：拉工具注册表（技能：authz-bypass）": true,
		"穷举 cdkey 键空间找最新万圣码":                    false,
		"": false,
	}
	for in, want := range cases {
		if got := hasSkillMarker(in); got != want {
			t.Errorf("hasSkillMarker(%q)=%v want %v", in, got, want)
		}
	}
}

func TestSuggestSkillsPicksSpecificFirst(t *testing.T) {
	got := suggestSkills("对兑换接口做竞态测试，重复领取同一兑换码")
	if len(got) == 0 || got[0] != "race-condition" {
		t.Fatalf("want race-condition first, got %v", got)
	}
	got = suggestSkills("遍历 api.233lyly.com 的 cdkey 接口与参数")
	if len(got) == 0 || got[0] != "api-recon" {
		t.Fatalf("want api-recon first, got %v", got)
	}
	if got := suggestSkills("整理一份运营文案"); len(got) != 0 {
		t.Fatalf("want no candidate, got %v", got)
	}
}

func TestSuggestSkillsCapsAtThree(t *testing.T) {
	got := suggestSkills("上传接口 ssrf 越权 注入 反序列化 竞态 缓存")
	if len(got) > 3 {
		t.Fatalf("cap 3 exceeded: %v", got)
	}
}

// 同一个信号词只能登记在一行里：同一个词出现在多行会让优先级含糊（先匹配到哪一行不确定）。
// 一个技能可以有多行（不同词组需要不同优先级，如路径穿越的词要排在文件上传之前），这是允许的。
func TestSkillSignalWordsAreUnique(t *testing.T) {
	owner := map[string]string{}
	for _, r := range skillSignalRules {
		if len(r.words) == 0 {
			t.Fatalf("skill %q has no signal words", r.skill)
		}
		for _, w := range r.words {
			lw := strings.ToLower(w)
			if prev, dup := owner[lw]; dup {
				t.Fatalf("signal word %q registered twice: %q and %q", w, prev, r.skill)
			}
			owner[lw] = r.skill
		}
	}
}

// 「附件 / 文件」这类词对上传和下载都适用：路径穿越的词更具体，必须先匹配到。
func TestSuggestSkillsPrefersTraversalOverUpload(t *testing.T) {
	got := suggestSkills("下载附件接口的 file 参数能否用 ../ 读到目录外文件")
	if len(got) == 0 || got[0] != "injection-exploit" {
		t.Fatalf("want injection-exploit first for traversal wording, got %v", got)
	}
	got = suggestSkills("上传接口能否传 php 并被解析执行")
	if len(got) == 0 || got[0] != "file-upload-exploit" {
		t.Fatalf("want file-upload-exploit first for upload wording, got %v", got)
	}
}

// 网店 / 游戏站攻击面补全（2026-12-08）：CSRF 与支付链必须能被信号词路由到。
func TestSuggestSkillsRoutesShopAttackSurface(t *testing.T) {
	cases := map[string]string{
		"验证改绑邮箱接口是否存在 csrf（跨站请求伪造）":                 "csrf-exploit",
		"伪造支付回调 notify 让未支付订单发货":                    "logic-abuse",
		"不付款直接访问成功页拿卡密":                             "logic-abuse",
		"用泄露账密库对登录口做撞库（凭据填充）验证限流键":                  "brute-force",
		"结算页隐藏字段改价后下单是否按 0.01 生成订单":                 "logic-abuse",
		"不付款直接访问成功页拿卡密（步骤跳过）":                       "logic-abuse",
		"验证登出与改密后旧 token 是否仍可访问订单":                  "authz-bypass",
		"用普通账号调管理接口测垂直越权":                           "authz-bypass",
		"检查登录验证码是否可重用、答案是否泄露":                       "brute-force",
		"检查用户接口是否返回 password_hash 等多余字段":            "misconfig-exploit",
		"测试 CORS 是否反射任意 Origin 并允许凭据":               "misconfig-exploit",
		"商品评价里能否存入脚本（存储型 XSS）":                      "xss-exploit",
		"下载附件接口的 file 参数能否用 ../ 读到目录外文件":            "injection-exploit",
		"XML 导入接口是否有 XXE 外部实体注入":                    "injection-exploit",
		"重定向接口 next 参数出现 %0d%0a 能否注入响应头（CRLF）":      "injection-exploit",
		"后台把评价导出成 CSV 是否有公式注入（=1+1）":                "injection-exploit",
		"无报错回显时能否用布尔盲注逐位读出数据":                       "injection-exploit",
		"sort 参数能否用 case when 注入（ORDER BY 注入）":      "injection-exploit",
		"关键词黑名单能否被双写绕过（WAF 绕过）":                     "injection-exploit",
		"检查登录接口连续失败是否有限流、能否枚举账号":                    "brute-force",
		"页面脚本把 location.hash 写进 innerHTML（DOM 型）":   "xss-exploit",
		"账户设置页没有 X-Frame-Options 能否被 iframe 嵌入点击劫持": "misconfig-exploit",
		"GraphQL 的 introspection 能拿到完整 schema 吗":    "graphql-exploit",
		"测试 pickle 反序列化入口是否真的执行 gadget":             "deserialization-exploit",
		"缓存键忽略非键输入，能否投毒 X-Forwarded-Host":           "cache-poisoning",
		"actuator/env 未授权能否读到数据库密码":                 "component-exploit",
	}
	for in, want := range cases {
		got := suggestSkills(in)
		if len(got) == 0 || got[0] != want {
			t.Errorf("suggestSkills(%q) first=%v, want %s", in, got, want)
		}
	}
}

func TestSkillNamingHint(t *testing.T) {
	if h := skillNamingHint([]string{"探越权（技能: authz-bypass）"}); h != "" {
		t.Fatalf("named intent must produce no hint, got %q", h)
	}
	h := skillNamingHint([]string{"探越权（技能: authz-bypass）", "对兑换接口做竞态测试", "整理运营文案"})
	if !strings.Contains(h, "第2条") || !strings.Contains(h, "race-condition") {
		t.Fatalf("hint missing 2nd-intent suggestion: %q", h)
	}
	if strings.Contains(h, "第1条") {
		t.Fatalf("hint must skip already-named intent: %q", h)
	}
	if !strings.Contains(h, "第3条") {
		t.Fatalf("hint must list unnamed intent without candidates: %q", h)
	}
}
