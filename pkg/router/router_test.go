package router

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"veil22/pkg/addr"
)

func TestTablesLoadedAndAccurate(t *testing.T) {
	v4, v6 := TableStats()
	if v4 < 3000 {
		t.Fatalf("expected >=3000 CN IPv4 merged ranges, got %d", v4)
	}
	if v6 < 200 {
		t.Fatalf("expected >=200 CN IPv6 merged ranges, got %d", v6)
	}

	mustCN := []string{
		"223.5.5.5",       // AliDNS
		"114.114.114.114", // 114DNS
		"119.29.29.29",    // DNSPod
		"180.101.49.12",   // Baidu Telecom
		"183.2.172.185",   // Tencent Telecom
		"39.156.66.10",    // Baidu CMCC
		"110.242.68.66",   // Baidu Unicom
		"2400:3200::1",    // AliDNS IPv6
		"2402:4e00::",     // DNSPod IPv6
	}
	for _, s := range mustCN {
		ip := netip.MustParseAddr(s)
		if !IsChinaIP(ip) {
			t.Errorf("expected %s to be CN IP", s)
		}
	}

	mustNotCN := []string{
		"1.1.1.1",         // Cloudflare
		"8.8.8.8",         // Google
		"142.250.1.1",     // Google
		"140.82.112.4",    // GitHub
		"149.154.167.99",  // Telegram
		"9.9.9.9",         // Quad9
		"203.198.23.208",  // HK PCCW
		"168.95.1.1",      // TW HiNet
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range mustNotCN {
		ip := netip.MustParseAddr(s)
		if IsChinaIP(ip) {
			t.Errorf("expected %s NOT to be CN IP", s)
		}
	}
}

func TestGlobalVsRuleAndHotSwitch(t *testing.T) {
	r := New(ModeGlobal, []string{"192.168.1.1:53", "1.1.1.1:53", "223.5.5.5:53"})

	// Verify overseas public DNS filtered out of DirectDNSServers.
	for _, srv := range r.DirectDNSServers() {
		if srv == "1.1.1.1:53" {
			t.Fatalf("overseas resolver leaked into DirectDNSServers: %v", r.DirectDNSServers())
		}
	}

	qq, _ := addr.Parse("weixin.qq.com:443")
	lan, _ := addr.Parse("192.168.1.10:80")
	cnIP, _ := addr.Parse("223.5.5.5:443")
	gh, _ := addr.Parse("github.com:443")
	gcn, _ := addr.Parse("www.google.cn:443")
	tgIP, _ := addr.Parse("149.154.167.99:443")
	cnTLD, _ := addr.Parse("www.tsinghua.edu.cn:443")
	unknown, _ := addr.Parse("example-non-cn-site.io:443")

	// Global mode proxies everything.
	for _, a := range []addr.Addr{qq, lan, cnIP, gh, gcn, tgIP, cnTLD, unknown} {
		if r.ShouldDirect(a) {
			t.Errorf("global mode should proxy %s", a)
		}
	}

	// Live hot-switch to Rule (split) mode.
	r.SetMode(ModeRule)
	for _, a := range []addr.Addr{qq, lan, cnIP, cnTLD} {
		if !r.ShouldDirect(a) {
			t.Errorf("rule mode should direct %s", a)
		}
	}
	for _, a := range []addr.Addr{gh, gcn, tgIP, unknown} {
		if r.ShouldDirect(a) {
			t.Errorf("rule mode should proxy %s", a)
		}
	}

	// Cached direct IP works in rule mode and is ignored in global mode.
	edge := netip.MustParseAddr("198.51.100.42")
	r.CacheDirectIPs([]netip.Addr{edge})
	if !r.ShouldDirectIP(edge) {
		t.Fatalf("expected cached CN edge IP to route direct in rule mode")
	}
	r.SetMode(ModeGlobal)
	if r.ShouldDirectIP(edge) {
		t.Fatalf("expected cached CN edge IP to route proxy in global mode")
	}
}

func TestDNSQueryAndAnswerParsing(t *testing.T) {
	// Minimal DNS query for "wx.qq.com" (A, IN)
	q := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // RD=1, QR=0
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		2, 'w', 'x', 2, 'q', 'q', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	name, ok := ExtractDNSQueryName(q)
	if !ok || name != "wx.qq.com" {
		t.Fatalf("got (%q, %v), want (wx.qq.com, true)", name, ok)
	}

	// Minimal DNS response with compressed pointer back to offset 12 -> 183.2.172.185
	resp := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
	resp = append(resp,
		0xC0, 0x0C, // ptr to offset 12
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3C, // TTL 60
		0x00, 0x04, // RDLEN 4
		183, 2, 172, 185,
	)
	if _, ok := ExtractDNSQueryName(resp); ok {
		t.Fatalf("response packet must not parse as query")
	}
	ips := ExtractDNSAnswerIPs(resp)
	if len(ips) != 1 || ips[0].String() != "183.2.172.185" {
		t.Fatalf("got answer IPs %v, want [183.2.172.185]", ips)
	}

	// Compression pointer loop must fail safely without hanging.
	loop := []byte{
		0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
		0xC0, 0x0C,
	}
	if _, ok := ExtractDNSQueryName(loop); ok {
		t.Fatalf("expected pointer loop to be rejected")
	}

	nx, ok := BuildDNSNXDomain(q)
	if !ok || len(nx) != len(q) {
		t.Fatalf("expected NXDOMAIN response of length %d, got ok=%v len=%d", len(q), ok, len(nx))
	}
	if flags := binary.BigEndian.Uint16(nx[2:4]); flags&0x800F != 0x8003 {
		t.Fatalf("expected QR=1 RCODE=3, got flags=0x%04x", flags)
	}
}

func TestModeDirectAndBettboxRuleOptions(t *testing.T) {
	opts := DefaultOptions()
	opts.BlockQUIC = true
	opts.AdBlock = true
	opts.CustomRules = []string{
		"rules:",
		"# comment line",
		"- 'DOMAIN-SUFFIX,corp-internal.io,DIRECT'",
		"- DOMAIN,force.baidu.com,日本",
		"DOMAIN-KEYWORD,secret-ai,PROXY",
		"IP-CIDR,203.0.113.0/24,DIRECT,no-resolve",
		"DST-PORT,8888,REJECT",
		"reject:tracker.custom.test",
		"!override.qq.com",
	}
	r := NewWithOptions(ModeRule, nil, opts)

	if r.CustomRuleCount() != 7 {
		t.Fatalf("expected 7 parsed custom rules, got %d", r.CustomRuleCount())
	}

	cases := []struct {
		net    string
		target string
		want   Action
		rule   string
	}{
		{"tcp", "api.corp-internal.io:443", ActionDirect, "CUSTOM:SUFFIX"},
		{"tcp", "force.baidu.com:443", ActionProxy, "CUSTOM:DOMAIN"},
		{"tcp", "my-secret-ai.org:443", ActionProxy, "CUSTOM:KEYWORD"},
		{"tcp", "203.0.113.42:443", ActionDirect, "CUSTOM:CIDR"},
		{"tcp", "example.com:8888", ActionReject, "CUSTOM:PORT"},
		{"tcp", "sub.tracker.custom.test:443", ActionReject, "CUSTOM:SUFFIX"},
		{"tcp", "override.qq.com:443", ActionProxy, "CUSTOM:SUFFIX"},
		{"udp", "youtube.com:443", ActionReject, "QUIC-BLOCK"},
		{"tcp", "ads.doubleclick.net:443", ActionReject, "ADBLOCK"},
		{"tcp", "updates.cdn-apple.com:443", ActionDirect, "APPLE-CN"},
		{"tcp", "download.windowsupdate.com:443", ActionDirect, "MICROSOFT-CN"},
		{"tcp", "steamcontent.com:443", ActionDirect, "GAMES-CN"},
		{"tcp", "nas.quickconnect.cn:443", ActionDirect, "SYNOLOGY"},
		{"tcp", "services.googleapis.cn:443", ActionProxy, "FORCE-PROXY"},
	}
	for _, tc := range cases {
		a, err := addr.Parse(tc.target)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.target, err)
		}
		dec := r.Decide(tc.net, a)
		if dec.Action != tc.want || dec.Rule != tc.rule {
			t.Errorf("%s %s: got (%s, %s), want (%s, %s)", tc.net, tc.target, dec.Action, dec.Rule, tc.want, tc.rule)
		}
	}

	// Disable AppleCNDirect & AdBlock live via SetOptions.
	opts.AppleCNDirect = false
	opts.AdBlock = false
	r.SetOptions(opts)
	apple, _ := addr.Parse("updates.cdn-apple.com:443")
	if dec := r.Decide("tcp", apple); dec.Action != ActionProxy {
		t.Fatalf("expected Apple CDN proxied when toggle off, got %+v", dec)
	}
	dc, _ := addr.Parse("ads.doubleclick.net:443")
	if dec := r.Decide("tcp", dc); dec.Action != ActionProxy {
		t.Fatalf("expected doubleclick proxied when adblock off, got %+v", dec)
	}

	// Direct mode bypasses everything including overseas & QUIC.
	r.SetMode(ModeDirect)
	gh, _ := addr.Parse("github.com:443")
	if dec := r.Decide("udp", gh); dec.Action != ActionDirect || dec.Rule != "DIRECT" {
		t.Fatalf("expected direct mode to bypass UDP:443, got %+v", dec)
	}
}
