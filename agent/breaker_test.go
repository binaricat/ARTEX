package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type breakerStubHook struct {
	blockName string
	rewrote   []byte
}

func (s *breakerStubHook) PreToolUse(_ context.Context, name string, input []byte) (bool, string, []byte) {
	if s.blockName != "" && name == s.blockName {
		return true, "inner-block", input
	}
	if s.rewrote != nil {
		return false, "", s.rewrote
	}
	return false, "", nil
}
func (s *breakerStubHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (s *breakerStubHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func q(s string) []byte { return []byte(s) }

func TestRepetitionBreakerBlocksIdentical(t *testing.T) {
	h := NewRepetitionBreakerHooks(nil, "test")
	in := q("{\"q\":\"users\",\"type\":\"endpoint\"}")
	for i := 1; i <= repBlockAt; i++ {
		if b, _, _ := h.PreToolUse(context.Background(), "list_assets", in); b {
			t.Fatalf("call %d should pass", i)
		}
	}
	b, msg, _ := h.PreToolUse(context.Background(), "list_assets", in)
	if !b || !strings.Contains(msg, "重复调用熔断") {
		t.Fatalf("call %d must be blocked with breaker msg", repBlockAt+1)
	}
}

func TestRepetitionBreakerNormalizesWhitespace(t *testing.T) {
	h := NewRepetitionBreakerHooks(nil, "test")
	a := q("{\"q\":\"users\"}")
	bb := q("{ \"q\" :  \"users\" }")
	// 交替发送 a 与空白变体 bb：归一化后同键，第 4 次必须被拦
	h.PreToolUse(context.Background(), "list_assets", a)
	h.PreToolUse(context.Background(), "list_assets", bb)
	h.PreToolUse(context.Background(), "list_assets", a)
	if blocked, _, _ := h.PreToolUse(context.Background(), "list_assets", bb); !blocked {
		t.Fatal("whitespace-variant of same args must count as identical")
	}
}

func TestRepetitionBreakerPassesDifferentArgsAndTools(t *testing.T) {
	h := NewRepetitionBreakerHooks(nil, "test")
	in := q("{\"q\":\"users\"}")
	for i := 0; i < repBlockAt; i++ {
		if b, _, _ := h.PreToolUse(context.Background(), "list_assets", in); b {
			t.Fatalf("same args within budget should pass, got block at %d", i+1)
		}
	}
	if b, _, _ := h.PreToolUse(context.Background(), "list_assets", q("{\"q\":\"orders\"}")); b {
		t.Fatal("different args must pass")
	}
	if b, _, _ := h.PreToolUse(context.Background(), "node_detail", in); b {
		t.Fatal("different tool with same args must pass")
	}
}

func TestRepetitionBreakerChainsInner(t *testing.T) {
	s := &breakerStubHook{blockName: "Bash"}
	h := NewRepetitionBreakerHooks(s, "test")
	if b, msg, _ := h.PreToolUse(context.Background(), "Bash", q("{\"command\":\"ls\"}")); !b || msg != "inner-block" {
		t.Fatal("inner block must pass through")
	}
	r := &breakerStubHook{rewrote: q("{\"k\":\"v\"}")}
	h2 := NewRepetitionBreakerHooks(r, "test")
	for i := 0; i < repBlockAt; i++ {
		if b, _, _ := h2.PreToolUse(context.Background(), "x", q("{\"original\":1}")); b {
			t.Fatal("rewritten variant should pass within budget")
		}
	}
	if b, _, _ := h2.PreToolUse(context.Background(), "x", q("{\"original\":\"different\"}")); !b {
		t.Fatal("rewritten-identical calls must be blocked on 4th")
	}
}
