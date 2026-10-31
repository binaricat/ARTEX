package agent

import "testing"

// 网关把「本期额度用尽」包装成 401（实测 MiMo/Lark radeon 网关）——必须能识别并推进链。
func TestQuotaExhaustedWrappedInUnauthorized(t *testing.T) {
	positives := []string{
		"openai-responses: status 401: {\"error\":{\"message\":\"Unauthorized: LLMGateway API key reached its current period usage limit.\",\"type\":\"invalid_request_error\"}}",
		"status 401 Unauthorized - LLMGateway API key reached its current period usage limit",
		"HTTP status 401: current period usage limit reached",
	}
	for _, m := range positives {
		if !IsQuotaExhaustedMessage(m) {
			t.Errorf("expected period-cap classification for %q", m)
		}
	}
	// 鉴权类 401 仍不得触发转移；周期额度语义遇到亚分钟窗口也不得触发。
	negatives := []string{
		"HTTP status 401: invalid api key",
		"HTTP status 401: insufficient_quota",
		"HTTP status 403: forbidden",
		"HTTP status 403: billing_hard_limit_reached",
		"status 401 Unauthorized",
		"HTTP status 429: rate limit exceeded",
		"status 401: period usage limit exceeded for 1 minute",
	}
	for _, m := range negatives {
		if IsQuotaExhaustedMessage(m) {
			t.Errorf("unexpected period-cap classification for %q", m)
		}
	}
}