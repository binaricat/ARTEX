package agent

import (
	"context"
	"net"
	"testing"
)

func TestExtractHosts(t *testing.T) {
	got := ExtractHosts("curl http://a.example.com:8080/x && ssh root@10.1.2.3; echo evil.io")
	want := map[string]bool{"a.example.com": true, "10.1.2.3": true, "evil.io": true}
	if len(got) != len(want) {
		t.Fatalf("got %v want keys of %v", got, want)
	}
	for _, h := range got {
		if !want[h] {
			t.Fatalf("unexpected host %q in %v", h, got)
		}
	}
	if h := ExtractHosts("pip install foo==1.2.3"); len(h) != 0 {
		t.Fatalf("versions must not be hosts, got %v", h)
	}
}

func TestScopeGateHooksBlockUndeclared(t *testing.T) {
	_, cidr4, _ := net.ParseCIDR("10.0.0.0/8")
	set := func() ([]string, []*net.IPNet, bool) {
		return []string{"example.com"}, []*net.IPNet{cidr4}, true
	}
	h := NewScopeGateHooks(nil, set, "test")
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"curl http://ok.example.com/"}`))
	if blocked {
		t.Fatalf("declared host must pass: %s", msg)
	}
	blocked, msg, _ = h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"curl http://evil.io/"}`))
	if !blocked || msg == "" {
		t.Fatal("undeclared host must be blocked with explanation")
	}
	blocked, _, _ = h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"nc -z 192.168.0.1 443"}`))
	if !blocked {
		t.Fatal("ip outside cidr must be blocked")
	}
	blocked, _, _ = h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"nc -z 10.9.9.9 443"}`))
	if blocked {
		t.Fatal("ip inside cidr must pass")
	}
	blocked, _, _ = h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"ls -la"}`))
	if blocked {
		t.Fatal("hostless command must pass")
	}
}

func TestScopeGateHooksPassthroughWhenNotEnforced(t *testing.T) {
	h := NewScopeGateHooks(nil, func() ([]string, []*net.IPNet, bool) { return nil, nil, false }, "test")
	blocked, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{"command":"curl http://anything.io/"}`))
	if blocked {
		t.Fatal("not enforced → passthrough")
	}
}