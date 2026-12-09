package router

import (
	"fmt"
	"net/netip"
	"testing"

	"veil22/pkg/addr"
)

func BenchmarkIsPrivateIP(b *testing.B) {
	ips := []netip.Addr{
		netip.MustParseAddr("192.168.1.42"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("223.5.5.5"),
		netip.MustParseAddr("::ffff:10.0.0.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("fe80::1"),
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IsPrivateIP(ips[i%len(ips)])
	}
}

func BenchmarkIsChinaIP(b *testing.B) {
	loadTables()
	ips := []netip.Addr{
		netip.MustParseAddr("223.5.5.5"),
		netip.MustParseAddr("114.114.114.114"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2400:3200::1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = IsChinaIP(ips[i%len(ips)])
	}
}

func BenchmarkDecideDomainBuiltin(b *testing.B) {
	opts := DefaultOptions()
	opts.AdBlock = true
	rt := NewWithOptions(ModeRule, nil, opts)
	hosts := []string{
		"www.google.com",
		"api.github.com",
		"sub.deep.example.org",
		"www.baidu.com",
		"cdn.bilibili.com",
		"swcdn.apple.com",
		"pagead2.googlesyndication.com",
		"news.tsinghua.edu.cn",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.DecideDomain(hosts[i%len(hosts)])
	}
}

func makeCustomRules(n int) []string {
	rules := make([]string, 0, n)
	for i := 0; i < n; i++ {
		switch i % 4 {
		case 0:
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,service-%d.example.net,DIRECT", i))
		case 1:
			rules = append(rules, fmt.Sprintf("DOMAIN,api-%d.internal.org,PROXY", i))
		case 2:
			rules = append(rules, fmt.Sprintf("IP-CIDR,198.51.%d.0/24,DIRECT", i%256))
		case 3:
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,tracker-%d.ads.test,REJECT", i))
		}
	}
	return rules
}

func BenchmarkDecideDomainCustomRules1000(b *testing.B) {
	opts := DefaultOptions()
	opts.CustomRules = makeCustomRules(1000)
	rt := NewWithOptions(ModeRule, nil, opts)
	hosts := []string{
		"www.google.com",
		"cdn.service-996.example.net",
		"api-997.internal.org",
		"x.tracker-999.ads.test",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.DecideDomain(hosts[i%len(hosts)])
	}
}

func BenchmarkDecideIPCustomRules1000(b *testing.B) {
	opts := DefaultOptions()
	opts.CustomRules = makeCustomRules(1000)
	rt := NewWithOptions(ModeRule, nil, opts)
	targets := []addr.Addr{
		{IP: netip.MustParseAddr("1.1.1.1"), Port: 443},
		{IP: netip.MustParseAddr("223.5.5.5"), Port: 443},
		{IP: netip.MustParseAddr("198.51.250.9"), Port: 443},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rt.Decide("tcp", targets[i%len(targets)])
	}
}

func BenchmarkRecordEvent(b *testing.B) {
	rt := New(ModeRule, nil)
	d := makeDecision(ActionProxy, "MATCH")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt.RecordEvent("tcp", "example.com:443", d)
	}
}
