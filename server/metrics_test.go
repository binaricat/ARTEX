package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestMetricsEndpointShape pins the Prometheus text format basics on a bare
// Server (no DB): build info, engine inflight gauge and task gauges render with
// proper HELP/TYPE headers; llm pool renders an enabled=0 gauge without DB.
func TestMetricsEndpointShape(t *testing.T) {
	s := &Server{
		m:      &Manager{},
		engine: NewEngine(nil),
	}
	rec := httptest.NewRecorder()
	s.metrics(rec, httptest.NewRequest("GET", "/api/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("metrics status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# HELP artex_build_info",
		"# TYPE artex_build_info gauge",
		"artex_build_info{version=",
		"# HELP artex_llm_pool_enabled",
		"artex_llm_pool_enabled 0",
		"# HELP artex_engine_llm_calls_inflight",
		"artex_engine_llm_calls_inflight 0",
		"artex_tasks_running 0",
		"artex_tasks_paused 0",
		"artex_tasks_queued 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q\n%s", want, body)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("content type=%q, want text/plain", rec.Header().Get("Content-Type"))
	}
}

// TestMetricsInflightCounts pins that in-flight LLM calls surface in the gauge.
func TestMetricsInflightCounts(t *testing.T) {
	s := &Server{
		m:      &Manager{},
		engine: NewEngine(nil),
	}
	s.engine.BeginLLMCall("7")
	s.engine.BeginLLMCall("7")
	s.engine.BeginLLMCall("9")
	defer s.engine.EndLLMCall("7")
	defer s.engine.EndLLMCall("7")
	defer s.engine.EndLLMCall("9")

	rec := httptest.NewRecorder()
	s.metrics(rec, httptest.NewRequest("GET", "/api/metrics", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "artex_engine_llm_calls_inflight 3") {
		t.Errorf("inflight gauge wrong:\n%s", body)
	}
}

// TestSanitizeLabelEscapes pins the Prometheus label escaping rules.
func TestSanitizeLabelEscapes(t *testing.T) {
	if got := sanitizeLabel("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Fatalf("sanitizeLabel=%q", got)
	}
	long := strings.Repeat("模", 200)
	if got := sanitizeLabel(long); len([]rune(got)) != 120 {
		t.Fatalf("long label not truncated: %d runes", len([]rune(got)))
	}
}
