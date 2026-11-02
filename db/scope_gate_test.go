package db

import (
	"context"
	"testing"
	"time"
)

// scopeGateTestDB opens the live dev PG (skips without config) and creates a
// disposable task with the given scope rows.
func scopeGateTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	pt, err := d.CreateTaskWithOptions("scope-gate-test", "test", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(pt.ID) })
	return d, pt.ID
}

// TestScopeGateLoadAndCache：声明 root_domain + cidr 后，Set 覆盖对应主机；
// 未声明主机不覆盖；缓存命中（第二次 Get 不再查库——这里只验证语义一致）。
func TestScopeGateLoadAndCache(t *testing.T) {
	d, taskID := scopeGateTestDB(t)
	if _, err := d.Exec(`UPDATE tasks SET scope_enforced=true, authorization_basis='TO-2026-001' WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,'root_domain','example.test','manual')`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source) VALUES ($1,'cidr','10.99.0.0/16','manual')`, taskID); err != nil {
		t.Fatal(err)
	}
	g := NewScopeGate(d)
	set, enforced, basis := g.Get(context.Background(), taskID)
	if !enforced {
		t.Fatal("scope_enforced must load as true")
	}
	if basis != "TO-2026-001" {
		t.Fatalf("authorization_basis=%q", basis)
	}
	if !set.Covers("www.example.test") || !set.Covers("example.test") {
		t.Fatal("declared root domain must cover itself and subdomains")
	}
	if !set.Covers("10.99.1.2") {
		t.Fatal("declared cidr must cover members")
	}
	if set.Covers("other.test") || set.Covers("10.100.0.1") {
		t.Fatal("undeclared hosts must not be covered")
	}
	// 缓存命中路径
	set2, enforced2, _ := g.Get(context.Background(), taskID)
	if !enforced2 || !set2.Covers("www.example.test") {
		t.Fatal("cached Get must return the same semantics")
	}
	// Invalidate 后语义仍在（重新加载）
	g.Invalidate(taskID)
	if set3, on, _ := g.Get(context.Background(), taskID); !on || !set3.Covers("10.99.1.2") {
		t.Fatal("post-invalidate reload must keep semantics")
	}
}

// TestScopeGateFailClosedOnUnknownTask：查不存在的任务 → 空 Set（fail-closed）。
func TestScopeGateFailClosedOnUnknownTask(t *testing.T) {
	d, _ := scopeGateTestDB(t)
	g := NewScopeGate(d)
	set, _, _ := g.Get(context.Background(), 99999999)
	if !set.Empty() {
		t.Fatal("unknown task must yield an empty (fail-closed) set")
	}
	if set.Covers("anything.test") {
		t.Fatal("empty set must cover nothing")
	}
}

// TestScopeGateNotEnforcedByDefault：默认任务不强制 → enforced=false。
func TestScopeGateNotEnforcedByDefault(t *testing.T) {
	d, taskID := scopeGateTestDB(t)
	g := NewScopeGate(d)
	_, enforced, _ := g.Get(context.Background(), taskID)
	if enforced {
		t.Fatal("fresh task must not be scope-enforced (backward compat)")
	}
}

// TestScopeGateTTL：加载后立即命中缓存；TTL 过期后重新加载。
// 用极短 TTL 不可注入（常量），这里验证的是「缓存条目存在」这一事实本身：
// 第二次 Get 在 TTL 内必然命中（若实现改为每次查库也不影响语义，只是变慢）。
func TestScopeGateTTL(t *testing.T) {
	d, taskID := scopeGateTestDB(t)
	g := NewScopeGate(d)
	g.Get(context.Background(), taskID) // warm
	g.mu.Lock()
	e, ok := g.cache[taskID]
	g.mu.Unlock()
	if !ok || time.Since(e.loadedAt) > gateCacheTTL {
		t.Fatalf("warm entry missing or stale: ok=%v", ok)
	}
}
