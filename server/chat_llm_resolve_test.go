package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestChatUnavailableReasonDistinguishesStates pins the operator-facing message
// to the configuration state: nothing configured vs. configured-but-not-activated
// must read differently so the user knows what to do.
//
// Pure-function test on purpose. The previous version emptied llm_profiles to
// reach the "nothing configured" state; because these tests run against whatever
// database DSN() points at, running the suite deleted a real installation's LLM
// profiles (2026-11-03, this repo's dev DB, 8 profiles). chatReasonFor is the
// pure decision extracted from the handler so every state is reachable without
// mutating a table.
func TestChatUnavailableReasonDistinguishesStates(t *testing.T) {
	if got := chatReasonFor(0, false, nil, nil); !strings.Contains(got, "尚未配置") {
		t.Fatalf("no-profile reason=%q, want 尚未配置", got)
	}
	if got := chatReasonFor(3, false, nil, nil); !strings.Contains(got, "没有已激活") {
		t.Fatalf("inactive reason=%q, want 没有已激活", got)
	}
	if got := chatReasonFor(3, true, nil, nil); strings.Contains(got, "尚未配置") || strings.Contains(got, "没有已激活") {
		t.Fatalf("active reason=%q should not report missing/inactive", got)
	}
	// 查询失败时不能谎报「尚未配置」——那是误导排查方向的说法。
	if got := chatReasonFor(0, false, errors.New("boom"), nil); strings.Contains(got, "尚未配置") {
		t.Fatalf("list error must not read as 尚未配置: %q", got)
	}
	if got := chatReasonFor(3, false, nil, errors.New("boom")); strings.Contains(got, "没有已激活") {
		t.Fatalf("active-lookup error must not read as 没有已激活: %q", got)
	}
}

// TestChatUnavailableReasonAgainstLiveDB exercises the real handler without
// deleting anything: it activates a fixture profile, checks the message stops
// reporting a missing/inactive config, then restores the previous active profile
// and removes only its own fixture. Pre-existing rows are never touched.
func TestChatUnavailableReasonAgainstLiveDB(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s, stop := newTestServer(t, m, td, td, td)
	defer stop()

	// Snapshot who was active so the fixture cannot change the machine's state.
	prev, _ := m.pg.ActiveProfile()

	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "chat-reason-fixture", Format: "anthropic", Model: "claude-x", APIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, id)
		_ = m.pg.DeleteProfile(id)
		if prev != nil {
			_ = m.pg.SetActiveProfile(prev.ID)
		}
	})

	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	if reason := s.chatUnavailableReason(); strings.Contains(reason, "尚未配置") || strings.Contains(reason, "没有已激活") {
		t.Fatalf("active profile should not report missing/inactive: %q", reason)
	}
}
