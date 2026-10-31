package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func asstText(s string) []llm.Message {
	return []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: s}}}}
}

// 回归:MiMo-V2.6-Flash 实测形态——宣布「正在复核,两秒就好——拉一次这两个匿名只读接口:」
// 后直接 end_turn,一个工具调用都没有。此前主会话无人兜底,用户只看到一句开场白。
func TestDanglingCommitmentDetection(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"colon tail", "正在复核，两秒就好——拉一次这两个匿名只读接口：", true},
		{"ma commitment", "马上给你，我先花几秒做一次只读在线复核，然后直接给结果。", true},
		{"wait a moment", "稍等，我查一下。", true},
		{"final answer", "复核完成。有效兑换码共 3 个：A、B、C，均已验证。", false},
		{"plain answer", "当前没有可用兑换码。", false},
		{"long report", strings.Repeat("报告正文。", 200) + "我先去查。", false},
	}
	for _, c := range cases {
		if got := IsDanglingCommitmentTurn(asstText(c.text)); got != c.want {
			t.Errorf("%s: got %v want %v (text=%.40s)", c.name, got, c.want, c.text)
		}
	}
	// 带工具调用的回合不算悬空
	withTool := []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockText, Text: "正在复核："},
		{Type: llm.BlockToolUse, ID: "c1", Name: "Read"},
	}}}
	if IsDanglingCommitmentTurn(withTool) {
		t.Error("turn with tool call must not be dangling")
	}
}

func TestDanglingNudgeHooksStop(t *testing.T) {
	h := NewDanglingNudgeHooks(nil, "test")
	prevent, blocking, _ := h.Stop(context.Background(), asstText("稍等，我去查。"))
	if prevent || len(blocking) != 1 || !strings.Contains(blocking[0], "续跑提醒") {
		t.Fatalf("want nudge injection, got prevent=%v blocking=%v", prevent, blocking)
	}
	// 正常最终回答不触发
	prevent, blocking, _ = h.Stop(context.Background(), asstText("复核完成，共 3 个有效码。"))
	if prevent || len(blocking) != 0 {
		t.Fatalf("final answer must pass through, got %v %v", prevent, blocking)
	}
	// 超过上限后放行
	for i := 0; i < danglingNudgeLimit; i++ {
		_, _, _ = h.Stop(context.Background(), asstText("稍等，我去查。"))
	}
	_, blocking, _ = h.Stop(context.Background(), asstText("稍等，我去查。"))
	if len(blocking) != 0 {
		t.Fatal("nudge limit must be enforced")
	}
}