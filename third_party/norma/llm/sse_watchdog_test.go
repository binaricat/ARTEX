package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 回归:网关在流中途静默挂死(TCP 活着但不再发帧)会让整个 agent 回合无声悬住
// (实测 32.6 分钟)。空闲看门狗必须在静默超时后取消请求并报错,让上层重试。
func TestStreamIdleWatchdog(t *testing.T) {
	old := DefaultSSEIdleTimeout
	DefaultSSEIdleTimeout = 60 * time.Millisecond
	defer func() { DefaultSSEIdleTimeout = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		flusher := w.(http.Flusher)
		w.Write([]byte("event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\"}}\n\n"))
		flusher.Flush()
		select {
		case <-r.Context().Done():
			return // client cancelled (watchdog) — exactly what we want
		case <-time.After(10 * time.Second):
			w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\"}"))
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{Format: FormatOpenAIResponses, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var streamErr error
	for ev, serr := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
		_ = ev
		if serr != nil {
			streamErr = serr
			break
		}
	}
	elapsed := time.Since(start)
	if streamErr == nil {
		t.Fatal("want error when stream stalls past idle timeout")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("watchdog fired too late: %v", elapsed)
	}
}
