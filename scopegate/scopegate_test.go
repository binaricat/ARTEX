package scopegate

import "testing"

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM:443":  "example.com",
		"[::1]:8080":       "::1",
		"api.x.com.":       "api.x.com",
		"  Host.CN ":       "host.cn",
		"127.0.0.1":        "127.0.0.1",
		"::1":              "::1",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q)=%q want %q", in, got, want)
		}
	}
}

func TestDomainMatch(t *testing.T) {
	s := &Set{}
	s.AddDomain("example.com")
	s.AddDomain("t.cn")
	if !s.Covers("example.com") || !s.Covers("a.example.com:443") {
		t.Fatal("exact/suffix domain must match")
	}
	if s.Covers("notexample.com") || s.Covers("example.com.evil.io") {
		t.Fatal("prefix/sibling must not match")
	}
	if !s.Covers("T.CN") {
		t.Fatal("case-insensitive")
	}
}

func TestIPMatch(t *testing.T) {
	s := &Set{}
	s.AddCIDR("10.0.0.0/8")
	s.AddIP("192.168.1.5")
	if !s.Covers("10.1.2.3") || !s.Covers("192.168.1.5:8080") {
		t.Fatal("cidr/ip must match")
	}
	if s.Covers("10.256.1.1") || s.Covers("192.168.1.6") {
		t.Fatal("out of range must not match")
	}
}

func TestEmpty(t *testing.T) {
	var s Set
	if !s.Empty() {
		t.Fatal("zero set must be empty")
	}
	s.AddDomain("x.com")
	if s.Empty() {
		t.Fatal("set with one domain is not empty")
	}
}
