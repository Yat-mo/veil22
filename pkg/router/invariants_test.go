package router

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"time"

	"veil22/pkg/addr"
)

func TestIsPrivateIPBitmaskMatchesPrefixOracle(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
	oracle := func(ip netip.Addr) bool {
		ip = ip.Unmap()
		if !ip.IsValid() {
			return false
		}
		for _, p := range prefixes {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	edges := []string{
		"0.0.0.0", "0.255.255.255", "1.0.0.0",
		"9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0",
		"100.63.255.255", "100.64.0.0", "100.127.255.255", "100.128.0.0",
		"169.253.255.255", "169.254.0.0", "169.255.0.0",
		"172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
		"192.0.0.0", "192.0.1.0", "192.0.2.0", "192.0.3.0", "192.168.0.1",
		"198.17.255.255", "198.18.0.0", "198.19.255.255", "198.20.0.0", "198.51.100.42", "203.0.113.5",
		"223.255.255.255", "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255",
		"::", "::1", "::2", "fbff::1", "fc00::1", "fdff::1", "fe00::1",
		"fe7f::1", "fe80::1", "febf::1", "fec0::1", "feff::1", "ff00::1",
		"::ffff:10.0.0.1", "::ffff:1.1.1.1",
	}
	for _, s := range edges {
		ip := netip.MustParseAddr(s)
		if got, want := IsPrivateIP(ip), oracle(ip); got != want {
			t.Fatalf("IsPrivateIP(%s) = %v, oracle = %v", s, got, want)
		}
	}
	rng := rand.New(rand.NewPCG(101, 202))
	for i := 0; i < 10000; i++ {
		var b4 [4]byte
		binary.BigEndian.PutUint32(b4[:], rng.Uint32())
		ip4 := netip.AddrFrom4(b4)
		if got, want := IsPrivateIP(ip4), oracle(ip4); got != want {
			t.Fatalf("IsPrivateIP(%s) = %v, oracle = %v", ip4, got, want)
		}
		var b16 [16]byte
		binary.BigEndian.PutUint64(b16[:8], rng.Uint64())
		binary.BigEndian.PutUint64(b16[8:], rng.Uint64())
		ip6 := netip.AddrFrom16(b16)
		if got, want := IsPrivateIP(ip6), oracle(ip6); got != want {
			t.Fatalf("IsPrivateIP(%s) = %v, oracle = %v", ip6, got, want)
		}
	}
}

func TestIsChinaIPOctetIndexMatchesFullScan(t *testing.T) {
	loadTables()
	linearV4 := func(v uint32) bool {
		for _, r := range cnV4 {
			if v >= r.start && v <= r.end {
				return true
			}
		}
		return false
	}
	rng := rand.New(rand.NewPCG(303, 404))
	for i := 0; i < 5000; i++ {
		var b4 [4]byte
		v := rng.Uint32()
		binary.BigEndian.PutUint32(b4[:], v)
		ip := netip.AddrFrom4(b4)
		if got, want := IsChinaIP(ip), linearV4(v); got != want {
			t.Fatalf("IsChinaIP(%s) = %v, linear = %v", ip, got, want)
		}
	}
}

// Differential property test proving customIndex preserves exact first-match linear order.
func TestCustomRulesIndexMatchesLinearOracle(t *testing.T) {
	rng := rand.New(rand.NewPCG(777, 888))
	actions := []string{"DIRECT", "PROXY", "REJECT"}
	lines := make([]string, 0, 400)
	for i := 0; i < 400; i++ {
		act := actions[rng.IntN(len(actions))]
		switch rng.IntN(6) {
		case 0:
			lines = append(lines, fmt.Sprintf("DOMAIN,h%d.d%d.test,%s", rng.IntN(25), rng.IntN(25), act))
		case 1:
			lines = append(lines, fmt.Sprintf("DOMAIN-SUFFIX,d%d.test,%s", rng.IntN(25), act))
		case 2:
			lines = append(lines, fmt.Sprintf("DOMAIN-KEYWORD,k%d,%s", rng.IntN(20), act))
		case 3:
			bits := []int{8, 16, 20, 24, 32}[rng.IntN(5)]
			lines = append(lines, fmt.Sprintf("IP-CIDR,198.%d.%d.%d/%d,%s", rng.IntN(256), rng.IntN(256), rng.IntN(256), bits, act))
		case 4:
			bits := []int{32, 48, 64, 128}[rng.IntN(4)]
			lines = append(lines, fmt.Sprintf("IP-CIDR6,2001:db8:%x::/%d,%s", rng.IntN(32), bits, act))
		case 5:
			lines = append(lines, fmt.Sprintf("DST-PORT,%d,%s", 8000+rng.IntN(30), act))
		}
	}
	parsed := ParseCustomRules(lines)
	idx := buildCustomIndex(parsed)

	for i := 0; i < 2000; i++ {
		host := fmt.Sprintf("sub%d.h%d.k%d.d%d.test", rng.IntN(5), rng.IntN(25), rng.IntN(25), rng.IntN(30))
		if i%3 == 0 {
			host = fmt.Sprintf("h%d.d%d.test", rng.IntN(25), rng.IntN(25))
		}
		port := uint16(0)
		if i%4 == 0 {
			port = uint16(8000 + rng.IntN(40))
		}
		var want Decision
		wantOK := false
		for _, cr := range parsed {
			if cr.matchDomain(host) || cr.matchPort(port) {
				want = makeDecision(cr.action, cr.tag)
				wantOK = true
				break
			}
		}
		got, gotOK := idx.matchDomain(host, port)
		if gotOK != wantOK || got != want {
			t.Fatalf("domain(%q, %d): idx=(%+v,%v) != linear=(%+v,%v)", host, port, got, gotOK, want, wantOK)
		}

		ip4 := netip.AddrFrom4([4]byte{198, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		wantOK = false
		want = Decision{}
		for _, cr := range parsed {
			if cr.matchIP(ip4) || cr.matchPort(port) {
				want = makeDecision(cr.action, cr.tag)
				wantOK = true
				break
			}
		}
		got, gotOK = idx.matchIP(ip4, port)
		if gotOK != wantOK || got != want {
			t.Fatalf("ip4(%s, %d): idx=(%+v,%v) != linear=(%+v,%v)", ip4, port, got, gotOK, want, wantOK)
		}

		ip6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", rng.IntN(40), rng.IntN(256)))
		wantOK = false
		want = Decision{}
		for _, cr := range parsed {
			if cr.matchIP(ip6) || cr.matchPort(port) {
				want = makeDecision(cr.action, cr.tag)
				wantOK = true
				break
			}
		}
		got, gotOK = idx.matchIP(ip6, port)
		if gotOK != wantOK || got != want {
			t.Fatalf("ip6(%s, %d): idx=(%+v,%v) != linear=(%+v,%v)", ip6, port, got, gotOK, want, wantOK)
		}
	}
}

func TestCNTablesStrictlySortedAndDisjoint(t *testing.T) {
	loadTables()
	if len(cnV4) == 0 || len(cnV6) == 0 {
		t.Fatalf("empty CN tables: v4=%d v6=%d", len(cnV4), len(cnV6))
	}
	for i, r := range cnV4 {
		if r.start > r.end {
			t.Fatalf("cnV4[%d] inverted: %d > %d", i, r.start, r.end)
		}
		if i > 0 && cnV4[i-1].end >= r.start {
			t.Fatalf("cnV4[%d] overlaps/unsorted: prev.end=%d cur.start=%d", i, cnV4[i-1].end, r.start)
		}
	}
	for i, r := range cnV6 {
		if r.start > r.end {
			t.Fatalf("cnV6[%d] inverted: %d > %d", i, r.start, r.end)
		}
		if i > 0 && cnV6[i-1].end >= r.start {
			t.Fatalf("cnV6[%d] overlaps/unsorted: prev.end=%d cur.start=%d", i, cnV6[i-1].end, r.start)
		}
	}
}

func TestCustomRuleMappedIPv6CIDRMatchesIPv4(t *testing.T) {
	opts := DefaultOptions()
	opts.CustomRules = []string{"IP-CIDR,::ffff:203.0.113.0/120,DIRECT"}
	rt := NewWithOptions(ModeRule, nil, opts)
	dec := rt.Decide("tcp", addr.Addr{IP: netip.MustParseAddr("203.0.113.5"), Port: 443})
	if dec.Action != ActionDirect {
		t.Fatalf("mapped IPv6 CIDR failed to match IPv4: got %+v", dec)
	}
}

func TestShorthandXRejectRule(t *testing.T) {
	opts := DefaultOptions()
	opts.CustomRules = []string{"x:ads.example.com"}
	rt := NewWithOptions(ModeRule, nil, opts)
	dec := rt.DecideDomain("sub.ads.example.com")
	if dec.Action != ActionReject {
		t.Fatalf("documented x: shorthand failed: got %+v", dec)
	}
}

func TestBuildDirectDNSListBracketedIPv6(t *testing.T) {
	list := buildDirectDNSList([]string{"[2001:4860::8888]"}, nil)
	if len(list) == 0 || list[0] != "[2001:4860::8888]:53" {
		t.Fatalf("bracketed IPv6 DNS malformed: got %v", list)
	}
}

func TestQueryDirectDNSRejectsMismatchedTxID(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		n, raddr, err := pc.ReadFromUDP(buf)
		if err != nil || n < 12 {
			return
		}
		// Craft spoofed response with WRONG TxID (flipped bits) and A record 9.8.7.6
		resp := make([]byte, n+16)
		copy(resp, buf[:n])
		resp[0] ^= 0xFF
		resp[1] ^= 0xFF
		binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1
		binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
		off := n
		resp[off] = 0xC0
		resp[off+1] = 0x0C
		binary.BigEndian.PutUint16(resp[off+2:off+4], 1)  // A
		binary.BigEndian.PutUint16(resp[off+4:off+6], 1)  // IN
		binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
		binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
		copy(resp[off+12:off+16], []byte{9, 8, 7, 6})
		_, _ = pc.WriteToUDP(resp, raddr)
	}()

	opts := DefaultOptions()
	opts.DirectDNS = []string{pc.LocalAddr().String()}
	rt := NewWithOptions(ModeRule, nil, opts)
	// Restrict exclusively to our mock DNS server.
	rt.optMu.Lock()
	rt.directDNS = []string{pc.LocalAddr().String()}
	rt.optMu.Unlock()

	query := make([]byte, 12+1+4+1+2+1+4)
	query[0], query[1] = 0x12, 0x34
	binary.BigEndian.PutUint16(query[4:6], 1) // QDCOUNT=1
	copy(query[12:], []byte{4, 't', 'e', 's', 't', 2, 'c', 'n', 0, 0, 1, 0, 1})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := rt.QueryDirectDNS(ctx, query); err == nil {
		t.Fatalf("DNS SPOOFING: accepted response with mismatched Transaction ID")
	}
	if rt.ShouldDirectIP(netip.MustParseAddr("9.8.7.6")) {
		t.Fatalf("DNS CACHE POISONING: cached IP from mismatched TxID response")
	}
}
