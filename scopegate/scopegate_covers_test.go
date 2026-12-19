package scopegate

import (
	"net"
	"testing"
)

// mustNets parses CIDRs into a slice for test fixtures.
func mustNets(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("bad cidr %q: %v", c, err)
		}
		out = append(out, n)
	}
	return out
}

// TestCoversAny：并集判定——命中返回下标，未命中返回空。
func TestCoversAny(t *testing.T) {
	sets := []*Set{
		{Domains: []string{"a.test"}},     // 0
		{Nets: mustNets(t, "10.0.0.0/8")}, // 1
		{Domains: []string{"b.test"}},     // 2
	}
	if hits := CoversAny(sets, "x.a.test"); len(hits) != 1 || hits[0] != 0 {
		t.Fatalf("domain hit=%v", hits)
	}
	if hits := CoversAny(sets, "10.9.9.9"); len(hits) != 1 || hits[0] != 1 {
		t.Fatalf("cidr hit=%v", hits)
	}
	if hits := CoversAny(sets, "zzz.test"); len(hits) != 0 {
		t.Fatalf("no hit expected, got %v", hits)
	}
	if hits := CoversAny(nil, "a.test"); len(hits) != 0 {
		t.Fatalf("empty sets must not cover, got %v", hits)
	}
}
