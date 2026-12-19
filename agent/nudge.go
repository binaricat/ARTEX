package agent

import (
	"context"
	"log"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 悬空承诺(dangling commitment)回合:模型输出了「我先去查 / 稍等 / 马上给结果」这类
// 过渡性文字、明显打算接着调工具,却以 end_turn 结束、一个工具调用都没发出。
// 这是网关/模型侧的间歇行为(实测 MiMo-V2.6-Flash:推理里决定拉取接口,正文也宣布了,
// 最终 output 里却没有 function_call)。对主会话而言就是「回答中断」:用户只看到一句
// 没有下文的开场白。空转续跑(steerHooks,isThinkingOnlyTurn)只覆盖「无正文无工具」,
// 覆盖不到这种「有正文无工具」的形态,所以这里单独识别并注入续跑指令。

// danglingMarkers 是过渡语的保守特征:第一人称的行动承诺。命中任意一个且该回合没有
// 工具调用,就视为悬空承诺。列表刻意收窄,避免把正常的最终回答误判成待续跑。
var danglingMarkers = []string{
	"我先", "让我先", "稍等", "马上给", "等我", "两秒", "几秒",
	"正在复核", "正在查", "正在处理", "接下来我", "我去查", "我来查", "让我拉",
}

// IsDanglingCommitmentTurn reports whether the latest assistant turn announced an
// action (transitional text, often ending with a colon) but ended the turn without
// issuing any tool call — the run stops mid-thought from the user's perspective.
// Short cap: transitional blurbs are short; a real final answer that merely mentions
// "我先" in its narrative is usually long.
func IsDanglingCommitmentTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		text := strings.TrimSpace(m.Text())
		if text == "" || len(m.ToolUses()) > 0 {
			return false
		}
		if len([]rune(text)) > 500 {
			return false
		}
		if strings.HasSuffix(text, "：") || strings.HasSuffix(text, ":") {
			return true
		}
		for _, mk := range danglingMarkers {
			if strings.Contains(text, mk) {
				return true
			}
		}
		return false
	}
	return false
}

// DanglingNudge 是悬空承诺回合注入的续跑指令。
const DanglingNudge = "【续跑提醒】你上一轮说要执行某个操作(例如「我先去查/稍等/拉取接口」),但实际没有发出任何工具调用就结束了回合,用户只会看到一句没有下文的开场白。请立即把你刚才宣布的操作真正用工具执行出来;如果你其实已经完成、可以直接回答,就现在给出完整的最终回答。不要再输出「稍等/我先」这类过渡语。"

// danglingNudgeLimit 是一次运行内悬空承诺续跑的次数上限(与空转续跑的默认一致)。
const danglingNudgeLimit = 2

// DanglingNudgeHooks wraps an optional inner HookRunner and revives runs whose last
// assistant turn was a dangling commitment (announced an action, issued no tool call).
type DanglingNudgeHooks struct {
	inner harness.HookRunner
	nudges *atomic.Int64
	label  string
}

// NewDanglingNudgeHooks builds the wrapper; inner may be nil.
func NewDanglingNudgeHooks(inner harness.HookRunner, label string) DanglingNudgeHooks {
	return DanglingNudgeHooks{inner: inner, nudges: new(atomic.Int64), label: label}
}

func (h DanglingNudgeHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h DanglingNudgeHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop revives a dangling-commitment turn by injecting the nudge once (bounded), so
// the model actually issues the tool call it announced instead of stranding the user.
func (h DanglingNudgeHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	prevent, blocking, msg := false, []string(nil), ""
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	if prevent || len(blocking) > 0 || !IsDanglingCommitmentTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > danglingNudgeLimit {
		log.Printf("[%s] 悬空承诺回合(宣布了操作但未调用工具)已达续跑上限 %d,放行收场", h.label, danglingNudgeLimit)
		return prevent, blocking, msg
	}
	log.Printf("[%s] 悬空承诺回合(宣布了操作但未调用工具),注入续跑指令 (%d/%d)", h.label, n, danglingNudgeLimit)
	return false, append(blocking, DanglingNudge), msg
}
