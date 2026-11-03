package server

import (
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/scopegate"
)

// newGatedManager builds a Manager carrying only a scope checker (no DB needed)
// so the in-process egress checks can be exercised in isolation.
func newGatedManager(check scopeCheckerFn) *Manager {
	m := &Manager{}
	m.scopeCheck.Store(&check)
	return m
}

// TestScopeDenialMessage：门启用时范围外主机被拒、范围内放行；门未启用时一律放行。
func TestScopeDenialMessage(t *testing.T) {
	m := newGatedManager(func(h string) (bool, []int64) {
		if h == "allowed.test" || strings.HasSuffix(h, ".allowed.test") {
			return true, []int64{7}
		}
		return false, nil
	})
	if msg := scopeDenialMessage(m, "blocked.test"); msg == "" {
		t.Fatal("host outside scope must be refused")
	} else if !strings.Contains(msg, "blocked.test") {
		t.Fatalf("refusal must name the host: %s", msg)
	}
	if msg := scopeDenialMessage(m, "allowed.test"); msg != "" {
		t.Fatalf("declared host must pass: %s", msg)
	}
	if msg := scopeDenialMessage(m, "x.allowed.test"); msg != "" {
		t.Fatalf("subdomain of a declared domain must pass: %s", msg)
	}
	// 门未启用 → 零影响（向后兼容）
	if msg := scopeDenialMessage(&Manager{}, "anything.test"); msg != "" {
		t.Fatalf("no gate must not refuse anything: %s", msg)
	}
}

// TestScopeActiveReflectsChecker：ScopeActive 与存储的 checker 一致。
func TestScopeActiveReflectsChecker(t *testing.T) {
	if (&Manager{}).ScopeActive() {
		t.Fatal("a manager without a checker must report inactive")
	}
	m := newGatedManager(func(string) (bool, []int64) { return true, nil })
	if !m.ScopeActive() {
		t.Fatal("a manager with a checker must report active")
	}
}

// TestScopeCheckerUnionsTasks：多任务并集——任一任务声明即放行，并回出声明方 id。
func TestScopeCheckerUnionsTasks(t *testing.T) {
	m := &Manager{}
	// scopeGate 为 nil 时 Get 返回空集（fail-closed）→ 用 scopegate 直接验证并集语义，
	// Manager 层只验证 checker 的装配（无任务 → nil）。
	if check := m.scopeChecker(nil, nil); check != nil {
		t.Fatal("no enforced task must yield no checker")
	}
	// 语义核验放在 scopegate.CoversAny（已有单测），这里验证集合覆盖判定一致。
	sets := []*scopegate.Set{
		{Domains: []string{"a.test"}},
		{Nets: mustNetsForScope(t, "10.0.0.0/8")},
	}
	if hits := scopegate.CoversAny(sets, "sub.a.test"); len(hits) != 1 {
		t.Fatalf("domain union hit=%v", hits)
	}
	if hits := scopegate.CoversAny(sets, "10.1.2.3"); len(hits) != 1 {
		t.Fatalf("cidr union hit=%v", hits)
	}
	if hits := scopegate.CoversAny(sets, "nope.test"); len(hits) != 0 {
		t.Fatalf("no union hit expected, got %v", hits)
	}
}

// mustNetsForScope parses CIDRs for test fixtures.
func mustNetsForScope(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("bad cidr %q: %v", c, err)
		}
		out = append(out, n)
	}
	return out
}

// TestScopeProxyEnvShape：注入的代理 env 必须覆盖各生态读取的变量名。
func TestScopeProxyEnvShape(t *testing.T) {
	// 无代理 → nil（直连，行为不变）
	s := &Server{m: &Manager{}}
	if env := s.scopeProxyEnv(); env != nil {
		t.Fatalf("no proxy must yield no env, got %v", env)
	}
	// 有全局代理 → 注入 HTTP(S)_PROXY / lowercase / ALL_PROXY / NODE_USE_ENV_PROXY
	s2 := &Server{m: &Manager{globalProxy: "127.0.0.1:9999"}}
	env := s2.scopeProxyEnv()
	need := map[string]bool{
		"HTTP_PROXY": false, "HTTPS_PROXY": false, "http_proxy": false,
		"https_proxy": false, "ALL_PROXY": false, "all_proxy": false,
		"NODE_USE_ENV_PROXY": false,
	}
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, want := need[k]; want {
				need[k] = true
			}
		}
	}
	for k, got := range need {
		if !got {
			t.Fatalf("proxy env missing %s (env=%v)", k, env)
		}
	}
}
