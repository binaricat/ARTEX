package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// TestChatTurnBudgetDefaultsAndClamp pins the wall-clock backstop for chat turns:
// default 1800s (a normal multi-tool turn runs minutes, not half an hour), and any
// ARTEX_CHAT_TURN_TIMEOUT_SECONDS value is clamped into [60, 7200] so a typo can
// neither wedge every turn nor defeat the backstop.
func TestChatTurnBudgetDefaultsAndClamp(t *testing.T) {
	s := &Server{}
	if got := s.chatTurnBudget(); got != 1800*time.Second {
		t.Fatalf("default budget=%v, want 1800s", got)
	}
	for raw, want := range map[string]time.Duration{
		"900":   900 * time.Second,  // valid override passes through
		"30":    60 * time.Second,   // below floor → clamped up
		"5":     60 * time.Second,   // far below floor → clamped up
		"99999": 7200 * time.Second, // above ceiling → clamped down
	} {
		t.Setenv("ARTEX_CHAT_TURN_TIMEOUT_SECONDS", raw)
		if got := s.chatTurnBudget(); got != want {
			t.Fatalf("ARTEX_CHAT_TURN_TIMEOUT_SECONDS=%s budget=%v, want %v", raw, got, want)
		}
	}
	t.Setenv("ARTEX_CHAT_TURN_TIMEOUT_SECONDS", "not-a-number")
	if got := s.chatTurnBudget(); got != 1800*time.Second {
		t.Fatalf("garbage env must fall back to default, got %v", got)
	}
}

// TestChatTurnTimeoutReleasesBusyAndNamesCause exercises the exact context
// composition the POST /api/chat handler builds (parent cancel-cause registered in
// chatCancel for stop/delete/shutdown, timeout child carrying
// agent.AbortChatTurnTimeout, turn goroutine ending via finishTaskChat) without
// needing a live task or LLM runtime. It pins the three behaviors the P0-2 fix
// depends on: a hung turn is interrupted, chatBusy is released (later messages are
// not 409), and the child deadline does not cancel the parent — so stop/delete
// semantics and the AbortChatTurnFinished release ritual stay intact.
func TestChatTurnTimeoutReleasesBusyAndNamesCause(t *testing.T) {
	s := &Server{chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}

	parent, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	// Same composition as server.go chat handler:
	turnCtx, turnCancel := context.WithTimeoutCause(parent, 50*time.Millisecond, agent.AbortChatTurnTimeout)
	s.chatBusy["t1"] = true
	s.chatCancel["t1"] = cancel

	childExpired := make(chan struct{})
	turnDone := make(chan struct{})
	releaseTurn := make(chan struct{})
	go func() { // fake in-flight turn: a hung LLM call blocks on ctx.Done()
		defer close(turnDone)
		<-turnCtx.Done() // budget fired → interrupted, like harness toolCtx
		close(childExpired)
		<-releaseTurn
		turnCancel()
		s.finishTaskChat("t1", cancel)
	}()

	select {
	case <-childExpired:
	case <-time.After(2 * time.Second):
		t.Fatal("turn ctx never expired at the budget deadline")
	}

	// While the turn is being interrupted, the parent (registered in chatCancel for
	// stop/delete) must still be alive — the child deadline ends only the turn.
	if err := parent.Err(); err != nil {
		t.Fatalf("parent ctx was cancelled by the child deadline: %v", err)
	}
	cause := context.Cause(turnCtx)
	var ac *agent.AbortCause
	if !errors.As(cause, &ac) || ac.Code != "chat_turn_timeout" {
		t.Fatalf("turn ctx cause=%v, want agent.AbortChatTurnTimeout", cause)
	}
	if code, short, text, ok := agent.AbortReason(turnCtx); !ok || code != "chat_turn_timeout" {
		t.Fatalf("AbortReason code=%q ok=%v, want chat_turn_timeout (short=%q text=%q)", code, ok, short, text)
	}

	close(releaseTurn)
	select {
	case <-turnDone:
	case <-time.After(2 * time.Second):
		t.Fatal("turn goroutine never finished after budget expiry")
	}

	s.chatMu.Lock()
	busy := s.chatBusy["t1"]
	_, reg := s.chatCancel["t1"]
	s.chatMu.Unlock()
	if busy {
		t.Fatal("chatBusy stuck after turn timeout — every later message would 409")
	}
	if reg {
		t.Fatal("chatCancel entry retained after finishTaskChat")
	}

	// Manual stop on a fresh turn must still abort it through the parent and clear
	// busy: the stop path runs through cancelTaskChat, untouched by the new child.
	parent2, cancel2 := context.WithCancelCause(context.Background())
	turnCtx2, turnCancel2 := context.WithTimeoutCause(parent2, time.Hour, agent.AbortChatTurnTimeout)
	defer turnCancel2()
	defer cancel2(nil)
	s.chatBusy["t2"] = true
	s.chatCancel["t2"] = cancel2
	stopped := make(chan struct{})
	go func() {
		<-turnCtx2.Done()
		turnCancel2()
		s.finishTaskChat("t2", cancel2)
		close(stopped)
	}()
	if !s.cancelTaskChat("t2", agent.AbortChatStoppedByUser) {
		t.Fatal("cancelTaskChat could not find the registered cancel func")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("manual stop did not abort the turn")
	}
	if code, _, _, _ := agent.AbortReason(turnCtx2); code != "chat_stopped_by_user" {
		t.Fatalf("manual stop cause=%q, want chat_stopped_by_user", code)
	}
	s.chatMu.Lock()
	busy2 := s.chatBusy["t2"]
	s.chatMu.Unlock()
	if busy2 {
		t.Fatal("chatBusy stuck after manual stop")
	}
}

// TestChatTurnCappedCtxSkipsWhenAgentBounded pins the conversations.go rule: the
// chat-turn ceiling wraps a conversation turn ONLY when the agent has no budget of
// its own (run_seconds=0). With a real budget the ctx must be returned untouched so
// agentcore's MaxDuration graceful settlement keeps governing.
func TestChatTurnCappedCtxSkipsWhenAgentBounded(t *testing.T) {
	base := context.Background()
	budget := 30 * time.Minute

	capped, cancelCapped := chatTurnCappedCtx(base, budget, 0)
	defer cancelCapped()
	if _, dlSet := capped.Deadline(); !dlSet {
		t.Fatal("unbounded agent turn must receive the chat-turn ceiling deadline")
	}
	if _, _, _, ok := agent.AbortReason(capped); ok {
		t.Fatal("live capped ctx must not report an abort reason yet")
	}

	same, cancelSame := chatTurnCappedCtx(base, budget, 20*time.Minute)
	defer cancelSame()
	if _, dlSet := same.Deadline(); dlSet {
		t.Fatal("agent with its own run_seconds budget must not get a parent deadline (would degrade MaxDuration settlement to hard abort)")
	}
	if same != context.Background() {
		t.Fatal("bounded-agent path must return the ctx untouched")
	}
}
