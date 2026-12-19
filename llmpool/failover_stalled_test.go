package llmpool

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestShouldFailoverStalledStream：上游静默（看门狗判定 stall）必须转移到下一个配置，
// 即便错误链里带着取消语义；真正的调用方取消/任务超时仍然不转移。
func TestShouldFailoverStalledStream(t *testing.T) {
	ctx := context.Background()
	stalled := fmt.Errorf("%w: %v", llm.ErrStreamStalled, context.Canceled)
	if !shouldFailover(ctx, stalled) {
		t.Fatal("stalled upstream must fail over to the next profile")
	}
	if shouldFailover(ctx, context.Canceled) {
		t.Fatal("plain caller cancel must NOT fail over")
	}
	if shouldFailover(ctx, context.DeadlineExceeded) {
		t.Fatal("task deadline must NOT fail over")
	}
	// 传输层错误（无 status）仍应转移。
	if !shouldFailover(ctx, errors.New("read tcp 127.0.0.1: connection reset")) {
		t.Fatal("transport error must fail over")
	}
}
