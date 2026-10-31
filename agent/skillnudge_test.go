package agent

import (
	"strings"
	"testing"
)

func TestHasSkillMarker(t *testing.T) {
	cases := map[string]bool{
		"探 act22 兑换提交侧（技能: logic-abuse）": true,
		"接 #4669 step3：拉工具注册表（技能：authz-bypass）": true,
		"穷举 cdkey 键空间找最新万圣码":              false,
		"":                          false,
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
