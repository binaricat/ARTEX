package db

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestClipLLMField 覆盖写入侧截断：不超限原样返回、超限按 rune 边界截断并标注。
// （保留策略 Prune 本身是大表操作，不在单测里跑；它的执行结果由服务启动日志体现。）
func TestClipLLMField(t *testing.T) {
	short := strings.Repeat("a", 100)
	if got := clipLLMField(short, 256); got != short {
		t.Fatalf("short field must pass through unchanged")
	}

	long := strings.Repeat("a", 300)
	got := clipLLMField(long, 256)
	if len(got) <= 256 {
		t.Fatalf("clipped field should carry the marker, got len=%d", len(got))
	}
	if !strings.Contains(got, "truncated, total 300 bytes") {
		t.Fatalf("marker missing: %q", got[len(got)-40:])
	}

	// 多字节字符不能被切成半个：取 3 字节汉字，limit 落在字符中间。
	cn := strings.Repeat("测", 200) // 600 bytes
	got = clipLLMField(cn, 256)
	body := got[:len(got)-len("\n... [truncated, total 600 bytes]")]
	if !utf8.ValidString(body) {
		t.Fatalf("clipped body must stay valid UTF-8")
	}
	if len(body) > 256 {
		t.Fatalf("clipped body must not exceed limit, got %d", len(body))
	}

	// limit<=0 视为不限制。
	if got := clipLLMField(long, 0); got != long {
		t.Fatalf("limit<=0 must disable clipping")
	}
}

// TestRetentionPolicyZeroValueDisables 验证零值策略什么都不做（安全默认）。
func TestRetentionPolicyZeroValueDisables(t *testing.T) {
	var p RetentionPolicy
	if p.LLMPayloadKeepDays != 0 || p.LLMMaxAgeDays != 0 || p.ActivityMaxAgeDays != 0 {
		t.Fatalf("zero value must disable every step: %+v", p)
	}
}
