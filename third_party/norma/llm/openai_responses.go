package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"
)

// openaiResponsesProvider speaks the OpenAI Responses API (POST /v1/responses),
// a different wire protocol from Chat Completions: the system prompt is a
// top-level `instructions`, history is a flat `input` array of items
// (message / function_call / function_call_output), tools are flattened, the
// output cap is `max_output_tokens`, reasoning strength is `reasoning.effort`,
// and streaming uses many named SSE events (response.output_text.delta, …)
// instead of choices[].delta. It translates all of that to and from the neutral
// content-block model so the harness is unchanged.
//
// It is stateless: store is false and the full history is sent every call, so it
// composes with the host's own transcript/compaction (no previous_response_id).
type openaiResponsesProvider struct{ cfg Config }

// ---- request ----

type orReq struct {
	Model           string        `json:"model"`
	Instructions    string        `json:"instructions,omitempty"`
	Input           []orInputItem `json:"input"`
	Tools           []orTool      `json:"tools,omitempty"`
	MaxOutputTokens int           `json:"max_output_tokens,omitempty"`
	Reasoning       *orReasoning  `json:"reasoning,omitempty"`
	Temperature     *float64      `json:"temperature,omitempty"`
	Stream          bool          `json:"stream"`
	Store           bool          `json:"store"`
}

type orReasoning struct {
	Effort string `json:"effort"`
}

// orInputItem is a union: a message (Role+Content string, no Type) or a typed
// function_call / function_call_output item. omitempty keeps each shape minimal
// so the API sees exactly one well-formed variant per item.
type orInputItem struct {
	Type      string `json:"type,omitempty"`
	Role      string `json:"role,omitempty"`
	Content   string `json:"content,omitempty"`
	CallID    string `json:"call_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	Output    string `json:"output,omitempty"`
}

type orTool struct {
	Type        string         `json:"type"` // "function"
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

func (p *openaiResponsesProvider) buildBody(req CompletionRequest, stream bool) ([]byte, error) {
	body := orReq{
		Model:           p.cfg.Model,
		Instructions:    joinSystem(req.System),
		Input:           toResponsesInput(req.Messages),
		MaxOutputTokens: req.MaxTokens,
		Temperature:     req.Temperature,
		Stream:          stream,
		Store:           false, // stateless: full history sent each call
	}
	// reasoning.effort is the Responses equivalent of reasoning_effort. A
	// per-request "disabled" (compaction's summary call) suppresses it; otherwise
	// send it only when configured.
	if req.Thinking != "disabled" && p.cfg.ReasoningEffort != "" {
		body.Reasoning = &orReasoning{Effort: p.cfg.ReasoningEffort}
	}
	for _, t := range req.Tools {
		body.Tools = append(body.Tools, orTool{Type: "function", Name: t.Name, Description: t.Description, Parameters: t.InputSchema})
	}
	return json.Marshal(body)
}

// toResponsesInput flattens neutral messages into Responses input items: text
// becomes a role message (string content), tool_use becomes a function_call, and
// tool_result becomes a function_call_output. Thinking blocks are dropped on
// replay (mirrors the Chat Completions adapter's default and avoids echoing
// provider-specific reasoning state the Responses API manages itself).
func toResponsesInput(msgs []Message) []orInputItem {
	var out []orInputItem
	for _, m := range msgs {
		role := string(m.Role)
		var text strings.Builder
		// flushText emits accumulated text as a role message, preserving block
		// order: a text block that precedes a tool_use/tool_result must appear
		// before that item in the input array, not after it.
		flushText := func() {
			if s := text.String(); s != "" {
				out = append(out, orInputItem{Role: role, Content: s})
				text.Reset()
			}
		}
		for _, b := range m.Content {
			switch b.Type {
			case BlockText:
				text.WriteString(b.Text)
			case BlockToolUse:
				flushText()
				args := string(b.Input)
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				out = append(out, orInputItem{Type: "function_call", CallID: b.ID, Name: b.Name, Arguments: args})
			case BlockToolResult:
				flushText()
				out = append(out, orInputItem{Type: "function_call_output", CallID: b.ToolUseID, Output: flattenText(b.Content)})
			}
		}
		flushText()
	}
	return out
}

func (p *openaiResponsesProvider) setHeaders(r *http.Request) {
	r.Header.Set("content-type", "application/json")
	r.Header.Set("authorization", "Bearer "+p.cfg.APIKey)
}

// ---- streaming ----

func (p *openaiResponsesProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		body, err := p.buildBody(req, true)
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		// 空闲看门狗:帧间静默超过 DefaultSSEIdleTimeout 判定网关挂死,取消请求让
		// 读取立刻解阻塞,错误交给上层重试/故障转移,而不是无声挂住整个回合。
		wctx, wd := startIdleWatchdog(ctx, DefaultSSEIdleTimeout)
		defer wd.stop()
		resp, err := doStream(wctx, p.cfg, p.cfg.BaseURL+"/responses", body, func(r *http.Request) {
			p.setHeaders(r)
			r.Header.Set("accept", "text/event-stream")
		}, "openai-responses")
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		defer resp.Body.Close()
		scan := newSSEScanner(resp.Body)
		for {
			event, data, serr := scan.next()
			wd.reset()
			if serr == io.EOF {
				return
			}
			if serr != nil {
				yield(StreamEvent{}, stalledErr(wd, wctx, serr))
				return
			}
			if data == "" {
				continue
			}
			evs, ok, perr := parseResponsesFrame(event, data)
			if perr != nil {
				yield(StreamEvent{}, perr)
				return
			}
			if !ok {
				continue
			}
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}
}

// parseResponsesFrame maps one named Responses SSE event to a neutral
// StreamEvent. Unrecognized events (response.created, *.in_progress, item.done,
// content_part.*, etc.) return ok=false and are skipped.
func parseResponsesFrame(event, data string) ([]StreamEvent, bool, error) {
	// The event name is authoritative; some gateways omit the SSE `event:` line
	// and put the discriminator only in the JSON `type` field, so fall back to it.
	var f struct {
		Type string `json:"type"`
		// output_item.added: item carries the function_call id/name.
		Item struct {
			Type      string `json:"type"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"item"`
		Delta    string `json:"delta"` // *_text.delta / function_call_arguments.delta
		Response struct {
			Status            string `json:"status"`
			IncompleteDetails *struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
			Usage *orUsage `json:"usage"`
			// Relay variant (open.bigmodel.cn): response.failed nests the error
			// inside the response object instead of the top level.
			Error *orError `json:"error"`
		} `json:"response"`
		Error *orError `json:"error"`
	}
	if err := json.Unmarshal([]byte(data), &f); err != nil {
		return nil, false, nil // tolerate keepalives / non-JSON
	}
	kind := event
	if kind == "" {
		kind = f.Type
	}
	switch kind {
	case "response.output_item.added":
		if f.Item.Type == "function_call" {
			// Some gateways never send response.function_call_arguments.delta and
			// instead carry the full arguments on output_item.added itself. Emit the
			// start event and, when arguments are already present, fold them in here
			// so downstream accumulators see a complete tool input.
			if strings.TrimSpace(f.Item.Arguments) != "" {
				return []StreamEvent{
					{Type: SEToolUseStart, ToolID: f.Item.CallID, ToolName: f.Item.Name},
					{Type: SEToolInputJSON, Text: f.Item.Arguments},
				}, true, nil
			}
			return []StreamEvent{{Type: SEToolUseStart, ToolID: f.Item.CallID, ToolName: f.Item.Name}}, true, nil
		}
	case "response.output_item.done":
		// Gateway variant: only output_item.done with full arguments, no added/delta
		// events at all (observed on proxies that buffer the whole item). The start
		// event may have been suppressed too, so treat this as a self-contained
		// function_call item: emit start+input together. The accumulator tolerates
		// duplicate SEToolUseStart for an already-started call? It does not — but a
		// gateway that skips .added only sends .done, so we never see both.
		if f.Item.Type == "function_call" && strings.TrimSpace(f.Item.Arguments) != "" {
			if !json.Valid([]byte(f.Item.Arguments)) {
				// Gateway truncated the arguments mid-stream (observed: long tool
				// inputs cut off with status=completed). An invalid tool input would
				// silently degrade to {} downstream and break the whole turn, so
				// surface it as a retryable stream error instead.
				return nil, false, fmt.Errorf("openai-responses: truncated tool arguments for %s (invalid JSON)", f.Item.Name)
			}
			return []StreamEvent{
				{Type: SEToolUseStart, ToolID: f.Item.CallID, ToolName: f.Item.Name},
				{Type: SEToolInputJSON, Text: f.Item.Arguments},
			}, true, nil
		}
	case "response.output_text.delta":
		if f.Delta != "" {
			return []StreamEvent{{Type: SETextDelta, Text: f.Delta}}, true, nil
		}
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		if f.Delta != "" {
			return []StreamEvent{{Type: SEThinkingDelta, Text: f.Delta}}, true, nil
		}
	case "response.function_call_arguments.delta":
		if f.Delta != "" {
			return []StreamEvent{{Type: SEToolInputJSON, Text: f.Delta}}, true, nil
		}
	case "response.completed", "response.incomplete":
		ev := StreamEvent{Type: SEMessageDelta, StopReason: "end_turn"}
		if f.Response.IncompleteDetails != nil && f.Response.IncompleteDetails.Reason == "max_output_tokens" {
			ev.StopReason = "max_tokens"
		}
		if f.Response.Usage != nil {
			ev.Usage = f.Response.Usage.norm()
		}
		return []StreamEvent{ev}, true, nil
	case "response.failed", "error":
		// Gateways disagree on where the failure payload lives: OpenAI puts it at
		// the top level, bigmodel-style relays nest it in response.error. Keep the
		// code in the message — quota routing upstream keys on markers such as
		// "insufficient_quota" that some relays put only in the code field.
		e := f.Error
		if e == nil {
			e = f.Response.Error
		}
		if e == nil {
			return nil, false, fmt.Errorf("openai-responses: stream error")
		}
		code, message := strings.TrimSpace(e.Code), strings.TrimSpace(e.Message)
		switch {
		case code != "" && message != "":
			return nil, false, fmt.Errorf("openai-responses: %s: %s", code, message)
		case code != "":
			return nil, false, fmt.Errorf("openai-responses: %s", code)
		default:
			return nil, false, fmt.Errorf("openai-responses: %s", message)
		}
	}
	return nil, false, nil
}

// ---- non-streaming ----

func (p *openaiResponsesProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	body, err := p.buildBody(req, false)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	resp, err := doStream(ctx, p.cfg, p.cfg.BaseURL+"/responses", body, func(r *http.Request) {
		p.setHeaders(r)
		r.Header.Set("accept", "application/json")
	}, "openai-responses")
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	return parseResponsesResponse(raw)
}

// orError is the Responses API failure payload. Code carries machine-readable
// reasons (insufficient_quota, quota_exceeded, …); some relays fill only code.
type orError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type orUsage struct {
	InputTokens        int `json:"input_tokens"`
	OutputTokens       int `json:"output_tokens"`
	InputTokensDetails struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

// norm maps Responses usage to the canonical Usage. InputTokens already counts
// the full input including cached tokens (OpenAI semantics); CacheReadTokens is
// the cached subset.
func (u orUsage) norm() Usage {
	return Usage{
		InputTokens:     u.InputTokens,
		OutputTokens:    u.OutputTokens,
		CacheReadTokens: u.InputTokensDetails.CachedTokens,
	}
}

// parseResponsesResponse decodes a non-streaming /v1/responses body into the
// neutral Message: output message text → text block, reasoning summary →
// thinking block, function_call → tool_use block (ID = call_id).
func parseResponsesResponse(raw []byte) (Message, string, Usage, error) {
	var r struct {
		Output []struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Summary []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"summary"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"output"`
		Status            string `json:"status"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Usage *orUsage `json:"usage"`
		Error *orError `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Message{}, "", Usage{}, fmt.Errorf("openai-responses: decode response: %w (body: %s)", err, truncate(string(raw), 500))
	}
	if r.Error != nil {
		if c := strings.TrimSpace(r.Error.Code); c != "" && strings.TrimSpace(r.Error.Message) != "" {
			return Message{}, "", Usage{}, fmt.Errorf("openai-responses: %s: %s", c, r.Error.Message)
		}
		return Message{}, "", Usage{}, fmt.Errorf("openai-responses: %s", r.Error.Message)
	}
	var usage Usage
	if r.Usage != nil {
		usage = r.Usage.norm()
	}
	var blocks []ContentBlock
	hasToolCall := false
	for _, item := range r.Output {
		switch item.Type {
		case "message":
			for _, c := range item.Content {
				if c.Type == "output_text" && c.Text != "" {
					blocks = append(blocks, TextBlock(c.Text))
				}
			}
		case "reasoning":
			// A reasoning item carries its thinking in `summary` (summary_text parts)
			// and/or in `content` (reasoning_text parts). The streaming path already
			// accepts both — response.reasoning_summary_text.delta and
			// response.reasoning_text.delta — so read both here too; taking only
			// `summary` drops the whole turn's thinking on models that fill `content`.
			var think strings.Builder
			for _, s := range item.Summary {
				think.WriteString(s.Text)
			}
			for _, c := range item.Content {
				if c.Type == "reasoning_text" {
					think.WriteString(c.Text)
				}
			}
			if think.Len() > 0 {
				blocks = append(blocks, ContentBlock{Type: BlockThinking, Thinking: think.String()})
			}
		case "function_call":
			args := item.Arguments
			if strings.TrimSpace(args) == "" {
				args = "{}"
			}
			blocks = append(blocks, ContentBlock{Type: BlockToolUse, ID: item.CallID, Name: item.Name, Input: []byte(args)})
			hasToolCall = true
		}
	}
	stop := "end_turn"
	if hasToolCall {
		stop = "tool_use"
	}
	if r.IncompleteDetails != nil && r.IncompleteDetails.Reason == "max_output_tokens" {
		stop = "max_tokens"
	}
	return Message{Role: RoleAssistant, Content: blocks}, stop, usage, nil
}
