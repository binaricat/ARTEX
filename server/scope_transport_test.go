package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestHTTPProxyTransportUsesRecordingProxyWhenScopeActive：范围强制启用且工具未显式
// 指定代理时，http 工具必须改走记录代理（否则代理门对它无效）。
func TestHTTPProxyTransportUsesRecordingProxyWhenScopeActive(t *testing.T) {
	m := &Manager{globalProxy: "127.0.0.1:9999"}
	fn := scopeCheckerFn(func(string) (bool, []int64) { return false, nil })
	m.scopeCheck.Store(&fn)
	s := &Server{m: m}

	// 门未启用 + 未指定代理 → 直连（nil transport）
	m2 := &Manager{globalProxy: "127.0.0.1:9999"}
	s2 := &Server{m: m2}
	tr := s2.httpProxyTransport(httpExec{})
	if tr != nil {
		t.Fatalf("no gate and no explicit proxy must stay direct, got %+v", tr)
	}

	// 门启用 + 未指定代理 → 走代理
	tr2 := s.httpProxyTransport(httpExec{})
	if tr2 == nil {
		t.Fatal("with the gate active the http tool must route through the proxy")
	}
	if tr2.Proxy == nil {
		t.Fatal("transport must carry a proxy function")
	}
	pu, err := tr2.Proxy(&http.Request{URL: &url.URL{Scheme: "http", Host: "x.test"}})
	if err != nil || pu == nil || !strings.Contains(pu.String(), "127.0.0.1:9999") {
		t.Fatalf("proxy must point at the egress proxy, got %v (%v)", pu, err)
	}

	// 用户显式指定代理 → 尊重用户配置（进程内检查仍兜底）
	tr3 := s.httpProxyTransport(httpExec{Proxy: "http://user-proxy.test:8080"})
	if tr3 == nil || tr3.Proxy == nil {
		t.Fatal("explicit proxy must be honoured")
	}
	pu3, _ := tr3.Proxy(&http.Request{URL: &url.URL{Scheme: "http", Host: "x.test"}})
	if pu3 == nil || !strings.Contains(pu3.String(), "user-proxy.test") {
		t.Fatalf("explicit proxy must win, got %v", pu3)
	}
}
