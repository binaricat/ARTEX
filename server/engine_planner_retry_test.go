package server

import (
	"testing"
	"time"
)

// 失败轮的退避：15s 起步线性增长，封顶到任务心跳间隔（不会比等心跳更慢）。
func TestPlannerRetryBackoff(t *testing.T) {
	ceiling := 5 * time.Minute
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, 15 * time.Second}, // 未失败过按 1 次算
		{1, 15 * time.Second},
		{2, 30 * time.Second},
		{3, 45 * time.Second},
		{100, ceiling}, // 封顶
	}
	for _, c := range cases {
		if got := plannerRetryBackoff(c.fails, ceiling); got != c.want {
			t.Errorf("plannerRetryBackoff(%d, %v)=%v want %v", c.fails, ceiling, got, c.want)
		}
	}
	// ceiling 缺省(0)时不封顶，退避照常增长。
	if got := plannerRetryBackoff(4, 0); got != time.Minute {
		t.Errorf("without ceiling want 1m, got %v", got)
	}
}

// 连续失败计数：逐次累加，成功一轮后清零。
func TestPlannerFailureStreak(t *testing.T) {
	e := &Engine{}
	if got := e.bumpPlannerFailure("9"); got != 1 {
		t.Fatalf("first failure streak=%d want 1", got)
	}
	if got := e.bumpPlannerFailure("9"); got != 2 {
		t.Fatalf("second failure streak=%d want 2", got)
	}
	if got := e.bumpPlannerFailure("10"); got != 1 {
		t.Fatalf("streak must be per task, got %d", got)
	}
	e.clearPlannerFailure("9")
	if got := e.bumpPlannerFailure("9"); got != 1 {
		t.Fatalf("after clear streak=%d want 1", got)
	}
}
