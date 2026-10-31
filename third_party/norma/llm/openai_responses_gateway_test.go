package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 回归：某些网关（如 developer.amd.com.cn radeon 代理）不发任何 *.delta 事件，
// 只发 output_item.added 且自带完整 arguments。此前参数被丢弃导致工具调用全部
// 以空 {} 落地。修复后 added/done 携带完整 arguments 时必须还原完整工具入参。
func TestResponsesGatewayNoDeltaEvents(t *testing.T) {
	stream := "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\"}}\n\n" +
		"event: response.output_item.added\n" +
		"data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_1\",\"name\":\"add_intent\",\"arguments\":\"{\\\"intents\\\":[{\\\"summary\\\":\\\"hi\\\"}]}\",\"status\":\"completed\"}}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":2}}}\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		w.Write([]byte(stream))
	}))
	defer srv.Close()
	p, err := NewProvider(Config{Format: FormatOpenAIResponses, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	msg := collect(t, p, CompletionRequest{Messages: []Message{UserText("go")}})
	if len(msg.Content) != 1 || msg.Content[0].Type != BlockToolUse {
		t.Fatalf("want one tool_use block, got %+v", msg.Content)
	}
	b := msg.Content[0]
	if b.Name != "add_intent" || b.ID != "call_1" {
		t.Fatalf("bad tool identity: %s %s", b.Name, b.ID)
	}
	if string(b.Input) != "{\"intents\":[{\"summary\":\"hi\"}]}" {
		t.Fatalf("arguments lost, got: %s", string(b.Input))
	}
}
// 回归：open.bigmodel.cn 等中转在 response.failed 事件里把错误嵌在 response.error
// （含 code），而不是顶层 error。此前解析不到，错误一律变成裸 "stream error"，
// 上游配额路由（insufficient_quota 等标记）完全失灵，渠道既不标记耗尽也不切换。
func TestResponsesGatewayNestedFailedError(t *testing.T) {
	stream := "event: response.created\n" +
		"data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\"}}\n\n" +
		"event: response.failed\n" +
		"data: " + `{"response":{"error":{"code":"insufficient_quota","message":"余额不足或无可用资源包,请充值。"},"id":"resp_1","model":"GLM-5.3-Flash"}}` + "\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		w.Write([]byte(stream))
	}))
	defer srv.Close()
	p, err := NewProvider(Config{Format: FormatOpenAIResponses, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	var streamErr error
	for ev, serr := range p.Stream(context.Background(), CompletionRequest{Messages: []Message{UserText("go")}}) {
		_ = ev
		if serr != nil {
			streamErr = serr
			break
		}
	}
	if streamErr == nil {
		t.Fatal("want error from response.failed")
	}
	msg := streamErr.Error()
	for _, marker := range []string{"insufficient_quota", "余额不足"} {
		if !strings.Contains(msg, marker) {
			t.Fatalf("error %q missing marker %q (quota routing broken)", msg, marker)
		}
	}
}
