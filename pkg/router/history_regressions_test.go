package router

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"veil22/pkg/addr"
)

// These use the public API present on 34acb49, not the current index internals.
func TestMappedPrefixProperty(t *testing.T) {
	for bits := 0; bits <= 32; bits++ {
		base := netip.MustParseAddr("203.0.113.197")
		prefix := netip.PrefixFrom(base, bits)
		mapped := netip.PrefixFrom(netip.AddrFrom16(base.As16()), 96+bits)
		o := DefaultOptions()
		o.CustomRules = []string{"IP-CIDR," + mapped.String() + ",REJECT"}
		r := NewWithOptions(ModeRule, nil, o)
		for bit := -1; bit < 32; bit++ {
			b := base.As4()
			if bit >= 0 {
				b[bit/8] ^= 0x80 >> (bit % 8)
			}
			ip := netip.AddrFrom4(b)
			for _, input := range []netip.Addr{ip, netip.AddrFrom16(ip.As16())} {
				reject := r.Decide("tcp", addr.Addr{IP: input, Port: 80}).Action == ActionReject
				if reject != prefix.Contains(ip) {
					t.Fatalf("prefix=%v ip=%v rejected=%v", mapped, input, reject)
				}
			}
		}
	}
}

func TestRejectSuffixShorthandProperty(t *testing.T) {
	for n := 1; n <= 63; n++ {
		domain := strings.Repeat("a", n) + ".example"
		o := DefaultOptions()
		o.CustomRules = []string{"x:" + domain}
		r := NewWithOptions(ModeRule, nil, o)
		for _, host := range []string{domain, "sub." + domain, strings.ToUpper(domain) + ".", "x" + domain, domain + ".other"} {
			norm := strings.ToLower(strings.TrimSuffix(host, "."))
			want := norm == domain || strings.HasSuffix(norm, "."+domain)
			if got := r.DecideDomain(host); (got.Action == ActionReject) != want {
				t.Fatalf("host=%q target=%q got=%v", host, domain, got)
			}
		}
	}
}

func TestResolverBracketsProperty(t *testing.T) {
	for i := 1; i <= 128; i++ {
		host := fmt.Sprintf("2001:db8::%x", i)
		want := net.JoinHostPort(host, "53")
		o := DefaultOptions()
		o.DirectDNS = []string{"[" + host + "]", host, want}
		got := NewWithOptions(ModeRule, nil, o).DirectDNSServers()
		count := 0
		for _, s := range got {
			if s == want {
				count++
			}
		}
		if len(got) == 0 || got[0] != want || count != 1 {
			t.Fatalf("host=%s got=%v", host, got)
		}
	}
}
