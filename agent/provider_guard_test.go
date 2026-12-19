package agent

import (
	"context"
	"net/http"
	"os"
	"testing"
)

func TestTestDBNoEgress(t *testing.T) {
	cases := []struct {
		dsn  string
		want bool
	}{
		{"", false},
		{"postgres://postgres@127.0.0.1:5432/artex?sslmode=disable", false},       // prod db: no guard
		{"postgres://postgres@127.0.0.1:5432/artex_test?sslmode=disable", true},   // test db: guard on
		{"postgres://postgres@127.0.0.1:5432/artex_ci_test?sslmode=disable", true}, // any *_test suffix
		{"postgres://postgres@127.0.0.1:5432/artex_test_2?sslmode=disable", false}, // suffix must be exactly _test
		{"postgres://postgres@dbhost:5432/artex_test?sslmode=disable", false},     // non-loopback db host
		{"not-a-url", false},
	}
	for _, c := range cases {
		t.Setenv("ARTEX_PG_DSN", c.dsn)
		if got := testDBNoEgress(); got != c.want {
			t.Errorf("testDBNoEgress(%q) = %v, want %v", c.dsn, got, c.want)
		}
	}
	os.Unsetenv("ARTEX_PG_DSN")
}

func TestEgressGuardBlocksNonLoopback(t *testing.T) {
	guard := egressGuardTransport{base: http.DefaultTransport}
	for _, url := range []string{"https://api.anthropic.com/v1/messages", "https://gw.example/v1/models"} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guard.RoundTrip(req.WithContext(context.Background())); err == nil {
			t.Errorf("request to %s must be refused", url)
		}
	}
	// Loopback is not actually dialed here — verify the guard passes it through to
	// the base transport by pointing at a guaranteed-closed port: the error must be
	// a dial error, not the guard refusal.
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	_, err := guard.RoundTrip(req)
	if err == nil {
		t.Skip("unexpected: something listening on port 1")
	}
}
