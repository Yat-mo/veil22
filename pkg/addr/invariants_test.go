package addr

import (
	"bytes"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestEncodedLenMatchesMarshalProperty(t *testing.T) {
	cases := []Addr{
		{IP: netip.MustParseAddr("1.2.3.4"), Port: 443},
		{IP: netip.MustParseAddr("2001:db8::1"), Port: 80},
		// Concrete counterexample: IPv4-mapped IPv6 address.
		{IP: netip.MustParseAddr("::ffff:1.2.3.4"), Port: 443},
		{Domain: "a", Port: 1},
		{Domain: strings.Repeat("x", 255), Port: 65535},
	}
	for _, a := range cases {
		raw, err := a.Marshal()
		if err != nil {
			t.Fatalf("Marshal(%+v): %v", a, err)
		}
		if got := a.EncodedLen(); got != len(raw) {
			t.Fatalf("EncodedLen(%+v) = %d, want len(Marshal()) = %d", a, got, len(raw))
		}
		dec, n, err := Decode(raw)
		if err != nil || n != len(raw) {
			t.Fatalf("Decode(%+v): n=%d len=%d err=%v", a, n, len(raw), err)
		}
		decR, err := ReadFrom(bytes.NewReader(raw))
		if err != nil || decR != dec {
			t.Fatalf("ReadFrom != Decode: %+v vs %+v (err=%v)", decR, dec, err)
		}
	}
}

func TestFromUDPAddrNilAndBounds(t *testing.T) {
	got := FromUDPAddr(nil)
	if got.IP.IsValid() || got.Port != 0 {
		t.Fatalf("FromUDPAddr(nil) = %+v, want zero Addr", got)
	}
	neg := FromUDPAddr(&net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: -1})
	if neg.Port != 0 {
		t.Fatalf("negative port wrapped to %d", neg.Port)
	}
	big := FromUDPAddr(&net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 70000})
	if big.Port != 0 {
		t.Fatalf("out-of-range port wrapped to %d", big.Port)
	}
}

func TestDecodeArbitraryBytesTotal(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	for i := 0; i < 2000; i++ {
		n := rng.IntN(300)
		b := make([]byte, n)
		for j := range b {
			b[j] = byte(rng.Uint32())
		}
		a, consumed, err := Decode(b)
		if err == nil {
			if consumed <= 0 || consumed > len(b) {
				t.Fatalf("invalid consumed=%d for len=%d", consumed, len(b))
			}
			m, merr := a.Marshal()
			if merr != nil {
				t.Fatalf("decoded addr failed Marshal: %+v err=%v", a, merr)
			}
			if a.EncodedLen() != len(m) {
				t.Fatalf("EncodedLen mismatch after Decode: %d != %d", a.EncodedLen(), len(m))
			}
		}
	}
}
