package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"bytes"
	"log"
	"sync"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// RepetitionBreakerHooks 在 HookRunner 之上补最后一种空转防线（nudge.go 覆盖
// 「有正文无工具」「无正文无工具」两型，都防不住本型）：模型在一次 run 内反复
// 发出完全相同的工具调用。task 9 实测单意图一轮重复 list_assets 上千次——重复
// 同参调用不产生新信息，只会烧光预算并放大上游故障。放行上限之后的同参调用一律
// 拦截，并把「换策略」要求作为工具错误回给模型。
type RepetitionBreakerHooks struct {
	inner harness.HookRunner
	st    *breakerState
	label string
}

// repBlockAt 是同一 (工具名, 归一化参数) 在一次 run 内的放行次数上限；超过后的
// 同参调用被拦截。3 次给足「确认响应真的没变」的空间。
const repBlockAt = 3

// BreakerMessage 是拦截时回给模型的纠偏指令。
const BreakerMessage = "【重复调用熔断】本次调用与之前完全相同（同工具、同参数），已被拦截。" +
	"重复同参调用不会产生新信息。请换策略：(1) 修改参数（过滤词/分页/字段/路径）；" +
	"(2) 换工具（node_detail、Read 已落盘的输出文件、record_fact 记录现状）；" +
	"(3) 信息已足够就直接给出结论。若确需重跑（外部状态可能已变），请让参数与之前可区分（如加注释或时间戳）并说明差异。"

type breakerState struct {
	mu   sync.Mutex
	seen map[string]int
}

// NewRepetitionBreakerHooks 包一层重复调用熔断；inner 可为 nil。
// 与 DanglingNudgeHooks 同型：值类型 + 指针状态，按值拷贝共享计数。
func NewRepetitionBreakerHooks(inner harness.HookRunner, label string) RepetitionBreakerHooks {
	return RepetitionBreakerHooks{inner: inner, st: &breakerState{seen: map[string]int{}}, label: label}
}

func (h RepetitionBreakerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		if block, msg, updated := h.inner.PreToolUse(ctx, name, input); block {
			return true, msg, updated // 内层已拦（权限/guard），不计入重复
		} else if len(updated) > 0 {
			input = updated // 内层改写过参数（如注入默认值），按改写后的形态判重
		}
	}
	key := name + "|" + normInputKey(input)
	h.st.mu.Lock()
	h.st.seen[key]++
	n := h.st.seen[key]
	h.st.mu.Unlock()
	if n > repBlockAt {
		log.Printf("[breaker %s] 拦截重复调用 %s（同参第 %d 次）", h.label, name, n)
		return true, BreakerMessage, input
	}
	return false, "", input
}

func (h RepetitionBreakerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 纯委托内层：熔断只作用于工具调用边界，不干预续跑判定。
func (h RepetitionBreakerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// normInputKey 把工具参数归一化（json.Compact 抹平空白/缩进差异；非法 JSON 按
// 原文）后取摘要，作为同参判定的键。
func normInputKey(input []byte) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, input); err != nil {
		buf.Write(input)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:8])
}
