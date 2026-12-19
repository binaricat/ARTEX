package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// ScopeGateHooks 在 Bash/WebFetch 工具调用前做授权范围的 best-effort 检查。
//
// 背景（docs/授权与范围.md）：代理层强制是主闸门，但存在不经 HTTP_PROXY 的通道
// （curl --noproxy、ssh、nc、直接 DNS 等）。这一层从命令文本里提取主机名/IP
// 字面量：提取到且不在范围内 → 拒绝并说明；提取不到 → 放行（best-effort，
// 宁可漏拦不可误杀；已知漏拦面见文档）。
type ScopeGateHooks struct {
	inner harness.HookRunner
	set   func() ([]string, []*net.IPNet, bool)
	label string
}

// NewScopeGateHooks wraps inner（可为 nil）。set 每次调用解析当前范围
// （server 侧借 ScopeGate 缓存，代价可忽略）；enforced=false 时完全透传。
func NewScopeGateHooks(inner harness.HookRunner, set func() ([]string, []*net.IPNet, bool), label string) ScopeGateHooks {
	return ScopeGateHooks{inner: inner, set: set, label: label}
}

var (
	hostRe = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})\b`)
	ipv4Re = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
)

// ExtractHosts 返回命令文本里出现的去重域名/IPv4 字面量（小写）。
func ExtractHosts(cmd string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, m := range hostRe.FindAllString(cmd, -1) {
		add(strings.ToLower(m))
	}
	for _, m := range ipv4Re.FindAllString(cmd, -1) {
		add(m)
	}
	return out
}

// coversHost 与 scopegate.Set 的判定一致（域后缀/IP 网段包含）。
func coversHost(host string, domains []string, nets []*net.IPNet) bool {
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// PreToolUse：Bash.command / WebFetch.url 中出现的主机必须全部在范围内。
func (h ScopeGateHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.set != nil {
		domains, nets, enforced := h.set()
		if enforced {
			var text string
			switch name {
			case "Bash":
				var in struct {
					Command string `json:"command"`
				}
				if json.Unmarshal(input, &in) == nil {
					text = in.Command
				}
			case "WebFetch":
				var in struct {
					URL string `json:"url"`
				}
				if json.Unmarshal(input, &in) == nil {
					text = in.URL
				}
			}
			if text != "" {
				var violators []string
				for _, host := range ExtractHosts(text) {
					if !coversHost(host, domains, nets) {
						violators = append(violators, host)
					}
				}
				if len(violators) > 0 {
					return true, fmt.Sprintf(
						"【范围外主机】%s 中的 %v 不在本任务授权范围内。若该目标确属测试范围，请先用 add_task_scope 声明（附依据）；否则请修正目标。注意：绕过代理（--noproxy/直连）同样会被拦截。",
						name, violators), input
				}
			}
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", input
}

func (h ScopeGateHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h ScopeGateHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
