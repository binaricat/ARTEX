package llmpool

import (
	"testing"
	"time"
)

// A configured soft-trip threshold replaces the default: two transient failures
// are enough, and the fixed cooldown replaces the 1/5/30min ladder.
func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	st := reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown=%v, want ~90s", d)
	}
	// Every later trip keeps the same fixed window instead of climbing the ladder.
	reg.Trip(1, "429", true)
	st = reg.Get(1)
	if d := time.Until(st.OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown=%v, want ~90s (fixed)", d)
	}
}

// A negative threshold turns off soft tripping entirely: transient failures never
// open the breaker, deterministic ones still do immediately.
func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := range 10 {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want never", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should stay closed for transient failures")
	}
	if !reg.Trip(1, "no credit", true) {
		t.Fatal("a hard failure must still trip immediately")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the default first rung (~1min)", d)
	}
}

// The zero policy is the historical behaviour: 3 transient failures, ladder cooldown.
func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown=%v, want the first ladder rung (~1min)", d)
	}
}

// 冷却窗口内再次失败要把窗口顺延：首档冷却(1min)比一次调用的重试预算(6x15s)还短，
// 不顺延的话窗口会在调用还没结束时就到期，下一次调用又会选中这个刚失败的后端。
func TestTripReArmsWindowWhileOpen(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 0) // 连续 2 次瞬时失败即熔断，冷却走默认阶梯(首档 1 分钟)
	if reg.Trip(7, "boom", false) {
		t.Fatal("first failure must not trip at threshold 2")
	}
	if !reg.Trip(7, "boom", false) {
		t.Fatal("second consecutive failure should trip")
	}
	first := reg.Get(7).OpenUntil
	time.Sleep(5 * time.Millisecond)
	if reg.Trip(7, "boom again", false) {
		t.Fatal("a failure inside the window must not count a new trip")
	}
	st := reg.Get(7)
	if !st.OpenUntil.After(first) {
		t.Fatalf("window must be re-armed from the latest failure: first=%v now=%v", first, st.OpenUntil)
	}
	if st.Trips != 1 {
		t.Fatalf("re-arm must not increment trips, got %d", st.Trips)
	}
	if !st.Open() {
		t.Fatal("breaker must still be open")
	}
}
