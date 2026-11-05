package server

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// TestIsLLMUnavailable：只有「全链耗尽」与「上游静默」算 LLM 不可用（该给用户提示），
// 普通 4xx/解析错误不算，避免噪声。
func TestIsLLMUnavailable(t *testing.T) {
	if !isLLMUnavailable(fmt.Errorf("%w：boom", llmpool.ErrExhausted)) {
		t.Fatal("chain exhausted must count as LLM unavailable")
	}
	if !isLLMUnavailable(fmt.Errorf("%w: timeout", llm.ErrStreamStalled)) {
		t.Fatal("stalled stream must count as LLM unavailable")
	}
	if isLLMUnavailable(errors.New("status 400: bad request")) {
		t.Fatal("a 4xx must NOT be reported as LLM unavailable")
	}
	if isLLMUnavailable(nil) {
		t.Fatal("nil must not be unavailable")
	}
}
