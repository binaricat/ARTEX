package server

import (
	"fmt"
	"log"
	"strings"
)

// scopeProxyEnv returns the environment that routes a subprocess's HTTP through
// the egress proxy (the recording MITM when capture is on), plus the CA vars the
// common toolchain needs to trust it — so a tool's own HTTP client cannot slip
// past the authorization gate by talking to the network directly.
//
// Mirrors agent.proxyEnv (same var set, same rationale): SSL_CERT_FILE covers
// curl/urllib/openssl, REQUESTS_CA_BUNDLE covers python requests, CURL_CA_BUNDLE
// covers curl, GIT_SSL_CAINFO covers git, NODE_EXTRA_CA_CERTS covers node.
// Empty proxy address → nil (direct, unchanged env).
func (s *Server) scopeProxyEnv() []string {
	if s == nil || s.m == nil {
		return nil
	}
	addr := s.m.ProxyAddr()
	if addr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + addr, "HTTPS_PROXY=" + addr,
		"http_proxy=" + addr, "https_proxy=" + addr,
		"ALL_PROXY=" + addr, "all_proxy=" + addr,
		"NODE_USE_ENV_PROXY=1",
	}
	if ca := s.m.ProxyCACert(); ca != "" {
		env = append(env,
			"SSL_CERT_FILE="+ca,
			"CURL_CA_BUNDLE="+ca,
			"REQUESTS_CA_BUNDLE="+ca,
			"GIT_SSL_CAINFO="+ca,
			"NODE_EXTRA_CA_CERTS="+ca,
		)
	}
	return env
}

// scopeProxyEnvForMCP returns the proxy env for a stdio MCP server launch.
// MCP servers are user-configured infrastructure; when the authorization gate is
// active we inject the recording proxy so the server's own egress is recorded and
// blocked by the proxy gate. Explicit user-provided proxy vars win (a user may
// deliberately point an MCP server at their own proxy) — the in-process scope
// check still covers the tool-call boundary.
func (s *Server) scopeProxyEnvForMCP(userEnv map[string]string) map[string]string {
	proxy := s.scopeProxyEnv()
	if len(proxy) == 0 {
		return userEnv
	}
	out := map[string]string{}
	for k, v := range userEnv {
		out[k] = v
	}
	for _, kv := range proxy {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, exists := out[k]; exists {
			continue // 用户显式配置优先
		}
		out[k] = v
	}
	return out
}

// mcpEnvOverride returns the env injected into stdio MCP servers: the proxy
// env so the server's own egress stays inside the authorization gate (and gets
// recorded). nil when no proxy is configured.
func (s *Server) mcpEnvOverride() map[string]string {
	if s == nil || s.m == nil {
		return nil
	}
	proxy := s.scopeProxyEnv()
	if len(proxy) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, kv := range proxy {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out
}

// scopeDenialMessage returns the user-facing refusal when host is outside the
// enforced authorization scope, or "" when the request may proceed (no gate
// active, or the host is covered by some enforced task).
func scopeDenialMessage(m *Manager, host string) string {
	if m == nil || !m.ScopeActive() || host == "" {
		return ""
	}
	if ok, ids := m.ScopeAllows(host); ok {
		return ""
	} else {
		return fmt.Sprintf("【范围外主机】%s 不在本任务授权范围内（已声明范围的任务 %v 都不含此主机）。若目标确属测试范围，先用 add_task_scope 声明（附依据），或修正目标。", host, ids)
	}
}

// logScopeDenial records a scope-gate denial in the standard log stream, which
// the log sink persists to server_logs (tag=scope-gate) — denials are auditable
// via the /api/logs endpoint and SQL, not just visible in the terminal.
func logScopeDenial(source, host string, ids []int64) {
	log.Printf("[scope-gate] %s 拒绝范围外主机 %s（声明方: %v）", source, host, ids)
}
