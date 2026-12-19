package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// startGatedProxy 起一个真实代理（动态空闲端口）并装上 check，返回其 URL。
func startGatedProxy(t *testing.T, check func(string) (bool, []int64)) string {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		if check == nil {
			tr.SetScopeGate(nil)
		} else {
			tr.SetScopeGate(check)
		}
		fail := make(chan error, 1)
		go func() { fail <- tr.Start() }()
		select {
		case err := <-fail:
			if err != nil {
				lastErr = err
				continue // 端口竞争：换一个再来
			}
			t.Fatal("proxy Start must block")
		case <-time.After(400 * time.Millisecond):
		}
		t.Cleanup(func() { _ = tr.Close() })
		return "http://127.0.0.1:" + fmt.Sprint(port)
	}
	t.Fatalf("cannot start gated proxy: %v", lastErr)
	return ""
}

// gatedGet 经代理请求 target，返回 (状态码, 授权门响应头)。
func gatedGet(t *testing.T, proxyURL, target string) (int, string) {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Artex-Scope-Gate")
}

// TestProxyScopeGateDeniesUndeclaredHost：拒绝一切的 check → 所有请求 403 且带
// X-Artex-Scope-Gate: denied；未装门（nil）→ 一切照旧 200。这覆盖了强制点的
// 两条核心路径（拒绝短路 / 未启用零影响）。
func TestProxyScopeGateDeniesUndeclaredHost(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	denyURL := startGatedProxy(t, func(string) (bool, []int64) { return false, nil })
	status, hdr := gatedGet(t, denyURL, backend.URL)
	if status != 403 {
		t.Fatalf("undeclared host must be 403, got %d", status)
	}
	if hdr != "denied" {
		t.Fatalf("denied response must carry the gate header, got %q", hdr)
	}

	openURL := startGatedProxy(t, nil)
	status, hdr = gatedGet(t, openURL, backend.URL)
	if status != 200 || hdr != "" {
		t.Fatalf("gateless proxy must pass through, got %d %q", status, hdr)
	}
}

// TestProxyScopeGateAllowsDeclaredHost：放行声明主机的 check → 200 且无拒绝头。
func TestProxyScopeGateAllowsDeclaredHost(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer backend.Close()

	allowURL := startGatedProxy(t, func(host string) (bool, []int64) {
		// 与 RefreshScopeGate 的真实判定同构：只放行被声明覆盖的主机。
		return host == "127.0.0.1", []int64{9}
	})
	status, hdr := gatedGet(t, allowURL, backend.URL)
	if status != 200 || hdr != "" {
		t.Fatalf("declared host must pass clean, got %d %q", status, hdr)
	}
}
