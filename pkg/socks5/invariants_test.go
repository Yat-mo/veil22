package socks5

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/mux"
	"veil22/pkg/router"
)

type invSpyDialer struct {
	tcpTarget atomic.Value
	udpCalls  atomic.Int32
}

func (s *invSpyDialer) OpenTCP(_ context.Context, target addr.Addr, _ []byte) (*mux.Stream, error) {
	s.tcpTarget.Store(target)
	return nil, errors.New("spy stop")
}

func (s *invSpyDialer) OpenUDP(_ context.Context, _ addr.Addr) (*mux.Stream, error) {
	s.udpCalls.Add(1)
	return nil, errors.New("spy stop")
}

// Counterexample: HTTP proxy bare IPv6 Host without explicit port (`Host: [2001:db8::1]`)
// previously saw `:` inside IPv6 literal, skipped `:80`/`:443`, and failed with HTTP 400.
func TestHTTPProxyBareIPv6HostAppendsDefaultPort(t *testing.T) {
	spy := &invSpyDialer{}
	srv := &MixedServer{Dialer: spy, DialTimeout: time.Second}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.handleHTTP(c2, bufio.NewReader(c2))
	}()

	_, _ = c1.Write([]byte("CONNECT [2001:db8::1] HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n"))
	resp, _ := bufio.NewReader(c1).ReadString('\n')
	<-done

	if strings.Contains(resp, "400 Bad Request") {
		t.Fatalf("bare IPv6 Host rejected with 400: %q", resp)
	}
	got, ok := spy.tcpTarget.Load().(addr.Addr)
	if !ok || got.IP != netip.MustParseAddr("2001:db8::1") || got.Port != 443 {
		t.Fatalf("parsed target = %+v (ok=%v), want [2001:db8::1]:443", got, ok)
	}
}

// Counterexample: In ModeDirect, sending a malformed UDP:53 packet previously fell through
// to getProxyStream() and leaked direct traffic into the proxy tunnel!
func TestModeDirectMalformedDNSNeverLeaksToProxy(t *testing.T) {
	spy := &invSpyDialer{}
	rt := router.New(router.ModeDirect, nil)
	srv := &MixedServer{Dialer: spy, Router: rt, DialTimeout: time.Second, UDPTimeout: 500 * time.Millisecond}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	tc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	// SOCKS5 greeting (no auth) + UDP ASSOCIATE 0.0.0.0:0
	_, _ = tc.Write([]byte{5, 1, 0})
	var g [2]byte
	_, _ = tc.Read(g[:])
	_, _ = tc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	_, _ = tc.Read(rep[:])
	udpPort := int(binary.BigEndian.Uint16(rep[8:10]))

	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()

	// Send malformed 4-byte UDP packet to 192.0.2.1:53 (ExtractDNSQueryName -> false).
	pkt := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 0xde, 0xad, 0xbe, 0xef}
	_, _ = uc.Write(pkt)
	time.Sleep(120 * time.Millisecond)

	if calls := spy.udpCalls.Load(); calls > 0 {
		t.Fatalf("PRIVACY/MODE LEAK: ModeDirect called proxy OpenUDP %d time(s) on port-53 UDP packet", calls)
	}
}
