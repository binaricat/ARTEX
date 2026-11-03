package scopegate

import (
	"net"
	"strings"
)

// Rule 是一条已展开的授权范围规则（域名或网段）。Company/ICP/keyword 类 scope
// 在入库/加载时展开成域名规则，门内只做两类判断：域名后缀匹配、网段包含。
type Rule struct {
	Domain string // 小写、不带端口；*.example.com 语义 = 以 .example.com 结尾或相等
	Net    *net.IPNet
}

// Set 是一个任务的全部已授权规则。零值 = 未声明任何范围。
type Set struct {
	Domains []string
	Nets    []*net.IPNet
}

// NormalizeHost 返回可用于匹配的小写主机名（去端口、去尾部点）。
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(h, "]"); i >= 0 {
		h = h[1:i] // [ipv6]
	} else if i := strings.LastIndex(h, ":"); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i] // host:port
	}
	return strings.TrimSuffix(h, ".")
}

// AddDomain 添加一条域名规则（自动小写）。
func (s *Set) AddDomain(d string) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return
	}
	for _, e := range s.Domains {
		if e == d {
			return
		}
	}
	s.Domains = append(s.Domains, d)
}

// AddCIDR 添加一条网段规则；v 为 "" 时忽略。
func (s *Set) AddCIDR(v string) {
	if _, n, err := net.ParseCIDR(strings.TrimSpace(v)); err == nil {
		s.Nets = append(s.Nets, n)
	}
}

// AddIP 是 AddCIDR 的单地址便捷形式。
func (s *Set) AddIP(ip string) {
	if p := net.ParseIP(strings.TrimSpace(ip)); p != nil {
		bits := 32
		if p.To4() == nil {
			bits = 128
		}
		s.AddCIDR(p.String() + "/" + itoa(bits))
	}
}

func itoa(n int) string {
	if n == 32 {
		return "32"
	}
	return "128"
}

// DomainMatch 判断 host 是否被域名规则覆盖：相等，或 host 以 ".domain" 结尾
// （example.com 覆盖 a.example.com，但不覆盖 notexample.com）。
func (s *Set) DomainMatch(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	for _, d := range s.Domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// IPMatch 判断 IP 字面量是否落入任一网段。
func (s *Set) IPMatch(host string) bool {
	h := NormalizeHost(host)
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	for _, n := range s.Nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Covers 是总的判断：域名命中或 IP 落网。host 可带端口。
func (s *Set) Covers(host string) bool {
	return s.DomainMatch(host) || s.IPMatch(host)
}

// Empty 报告是否未声明任何范围。
func (s *Set) Empty() bool { return len(s.Domains) == 0 && len(s.Nets) == 0 }

// CoversAny reports the indices of the sets that cover host. 授权门的多任务并集
// 判定放在这里（纯函数、可单测）：Manager 的代理门与各执行器的进程内检查共用
// 同一套语义，避免"代理放行但执行器拒绝"这类不一致。
func CoversAny(sets []*Set, host string) []int {
	var hits []int
	for i, s := range sets {
		if s != nil && s.Covers(host) {
			hits = append(hits, i)
		}
	}
	return hits
}
