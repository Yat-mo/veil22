package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/mux"
	"veil22/pkg/router"
)

type spyDialer struct {
	tcpCalls atomic.Int32
	udpCalls atomic.Int32
}

func (d *spyDialer) OpenTCP(ctx context.Context, target addr.Addr, earlyData []byte) (*mux.Stream, error) {
	d.tcpCalls.Add(1)
	return nil, errors.New("proxy-called")
}

func (d *spyDialer) OpenUDP(ctx context.Context, target addr.Addr) (*mux.Stream, error) {
	d.udpCalls.Add(1)
	return nil, errors.New("proxy-udp-called")
}

func TestMixedServerSplitRoutingHotSwitch(t *testing.T) {
	// Local TCP echo server on 127.0.0.1 (private IP: direct in rule mode, proxied in global mode)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				_, _ = io.Copy(cc, cc)
			}(c)
		}
	}()

	spy := &spyDialer{}
	rt := router.New(router.ModeRule, nil)
	srv := &MixedServer{Dialer: spy, Router: rt, DialTimeout: 3 * time.Second}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() { _ = srv.Serve(proxyLn) }()

	// 1. In rule mode, connecting to 127.0.0.1:<echo> via HTTP CONNECT must bypass spyDialer and echo directly.
	c, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("CONNECT " + echoLn.Addr().String() + " HTTP/1.1\r\nHost: " + echoLn.Addr().String() + "\r\n\r\n"))
	hdr := make([]byte, 128)
	n, err := c.Read(hdr)
	if err != nil || string(hdr[:12]) != "HTTP/1.1 200" {
		t.Fatalf("expected 200 direct connect in rule mode, got %q err=%v", string(hdr[:n]), err)
	}
	_, _ = c.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo mismatch: %q err=%v", string(got), err)
	}
	_ = c.Close()
	if spy.tcpCalls.Load() != 0 {
		t.Fatalf("expected 0 proxy calls in rule mode for LAN target, got %d", spy.tcpCalls.Load())
	}

	// 2. Hot-switch to global mode: same target must now invoke spyDialer!
	rt.SetMode(router.ModeGlobal)
	c2, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte("CONNECT " + echoLn.Addr().String() + " HTTP/1.1\r\nHost: " + echoLn.Addr().String() + "\r\n\r\n"))
	n2, _ := c2.Read(hdr)
	_ = c2.Close()
	if spy.tcpCalls.Load() != 1 || string(hdr[:12]) != "HTTP/1.1 502" {
		t.Fatalf("expected spyDialer called once in global mode, calls=%d resp=%q", spy.tcpCalls.Load(), string(hdr[:n2]))
	}

	// 3. Hot-switch to direct mode: bypasses proxy again without touching spyDialer!
	rt.SetMode(router.ModeDirect)
	c3, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c3.Write([]byte("CONNECT " + echoLn.Addr().String() + " HTTP/1.1\r\nHost: " + echoLn.Addr().String() + "\r\n\r\n"))
	n3, _ := c3.Read(hdr)
	_ = c3.Close()
	if spy.tcpCalls.Load() != 1 || string(hdr[:12]) != "HTTP/1.1 200" {
		t.Fatalf("expected direct 200 in direct mode, calls=%d resp=%q", spy.tcpCalls.Load(), string(hdr[:n3]))
	}

	// 4. Custom REJECT rule returns 403 Forbidden cleanly without calling proxy!
	opts := router.DefaultOptions()
	opts.CustomRules = []string{"DOMAIN,blocked.example,REJECT"}
	rt.SetOptions(opts)
	rt.SetMode(router.ModeRule)
	c4, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c4.Write([]byte("CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n"))
	n4, _ := c4.Read(hdr)
	_ = c4.Close()
	if spy.tcpCalls.Load() != 1 || string(hdr[:12]) != "HTTP/1.1 403" {
		t.Fatalf("expected 403 for REJECT rule, calls=%d resp=%q", spy.tcpCalls.Load(), string(hdr[:n4]))
	}
}

func TestSOCKS5UDPSplitDNS(t *testing.T) {
	// Mock local CN UDP DNS returning 198.51.100.77 for any query.
	dnsSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := dnsSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 198, 51, 100, 77)
			_, _ = dnsSrv.WriteToUDP(resp, ra)
		}
	}()

	spy := &spyDialer{}
	rt := router.New(router.ModeRule, []string{dnsSrv.LocalAddr().String()})
	srv := &MixedServer{Dialer: spy, Router: rt, DialTimeout: 2 * time.Second, UDPTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	// SOCKS5 handshake + UDP ASSOCIATE
	ctrl, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var auth [2]byte
	_, _ = io.ReadFull(ctrl, auth[:])
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var repHdr [3]byte
	_, _ = io.ReadFull(ctrl, repHdr[:])
	if repHdr[1] != 0x00 {
		t.Fatalf("UDP associate failed: %v", repHdr)
	}
	relayAddr, err := addr.ReadFrom(ctrl)
	if err != nil {
		t.Fatal(err)
	}

	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()
	relayUDP := &net.UDPAddr{IP: relayAddr.IP.AsSlice(), Port: int(relayAddr.Port)}

	// Send DNS query for CN domain "qq.com" targeted at 1.1.1.1:53 -> must go DIRECT & stamp 1.1.1.1:53 back!
	cnQuery := []byte{
		0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
		2, 'q', 'q', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	pkt := append([]byte{0, 0, 0, 0x01, 1, 1, 1, 1, 0, 53}, cnQuery...)
	_, _ = cliUDP.WriteToUDP(pkt, relayUDP)

	_ = cliUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	rbuf := make([]byte, 2048)
	rn, _, err := cliUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatalf("expected direct split-DNS reply, got err: %v", err)
	}
	gotSrc, _, err := addr.Decode(rbuf[3:rn])
	if err != nil || gotSrc.IP.String() != "1.1.1.1" || gotSrc.Port != 53 {
		t.Fatalf("expected reply stamped with original 1.1.1.1:53, got %v err=%v", gotSrc, err)
	}
	if spy.udpCalls.Load() != 0 {
		t.Fatalf("expected 0 proxy UDP calls for CN split-DNS, got %d", spy.udpCalls.Load())
	}
	if !rt.ShouldDirectIP(netip.MustParseAddr("198.51.100.77")) {
		t.Fatalf("expected CN DNS answer IP 198.51.100.77 cached as direct")
	}

	// Send DNS query for overseas domain "github.com" -> MUST invoke proxy OpenUDP (no leak!).
	osQuery := []byte{
		0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
		6, 'g', 'i', 't', 'h', 'u', 'b', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	pkt2 := append([]byte{0, 0, 0, 0x01, 1, 1, 1, 1, 0, 53}, osQuery...)
	_, _ = cliUDP.WriteToUDP(pkt2, relayUDP)
	time.Sleep(150 * time.Millisecond)
	if spy.udpCalls.Load() < 1 {
		t.Fatalf("expected overseas DNS query to attempt proxy UDP tunnel, got 0 calls")
	}
}
