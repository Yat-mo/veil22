package mux_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"veil22/pkg/addr"
	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/mux"
	"veil22/pkg/padding"
	"veil22/pkg/socks5"
	"veil22/pkg/transport"
)

func newSessionPair(t *testing.T, rekeyRecs uint64, onStream func(*mux.Stream)) (*mux.Session, *mux.Session) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		cCh <- c
	}()
	clientRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverRaw := <-cCh

	psk, _ := vcrypto.GeneratePSK()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, psk[:], nil, psk[:], psk[:], psk[:], psk[:])
	cRC, _ := transport.NewRecordConn(clientRaw, transport.FramingTLS13, keys, true)
	sRC, _ := transport.NewRecordConn(serverRaw, transport.FramingTLS13, keys, false)

	sSess := mux.NewSession(sRC, mux.SessionOptions{
		IsClient:         false,
		PaddingScheme:    padding.MustDefault(),
		InnerTLSShaping:  true,
		BulkRecordJitter: true,
		RekeyMaxRecords:  rekeyRecs,
		OnStream:         onStream,
	})
	cSess := mux.NewSession(cRC, mux.SessionOptions{
		IsClient:         true,
		PaddingScheme:    padding.MustDefault(),
		InnerTLSShaping:  true,
		BulkRecordJitter: true,
		RekeyMaxRecords:  rekeyRecs,
	})
	t.Cleanup(func() {
		_ = cSess.Close()
		_ = sSess.Close()
	})
	return cSess, sSess
}

func TestMuxConcurrentFlowControlHalfCloseAndRekey(t *testing.T) {
	// Echo server honoring TCP half-close (reads until EOF, writes hash + payload back, closes write).
	cSess, _ := newSessionPair(t, 12 /* frequent hitless rekey! */, func(st *mux.Stream) {
		defer st.Close()
		_ = st.SendSYNACK(nil)
		data, err := io.ReadAll(st)
		if err != nil {
			return
		}
		sum := sha256.Sum256(data)
		_, _ = st.Write(sum[:])
		_, _ = st.Write(data)
		_ = st.CloseWrite()
	})

	// Test Ping/Pong
	rtt, err := cSess.Ping(context.Background())
	if err != nil || rtt < 0 {
		t.Fatalf("Ping failed: %v", err)
	}

	// 8 concurrent streams, each exceeding the 512 KiB flow-control window (600 KiB each = 4.8 MiB total)
	const numStreams = 8
	const payloadSize = 600 * 1024
	target, _ := addr.Parse("127.0.0.1:9999")

	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, payloadSize)
			_, _ = rand.Read(payload)
			wantSum := sha256.Sum256(payload)

			st, err := cSess.OpenStream(context.Background(), mux.ProtoTCP, target, nil)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()

			if _, err := st.Write(payload); err != nil {
				errCh <- err
				return
			}
			if err := st.CloseWrite(); err != nil {
				errCh <- err
				return
			}
			resp, err := io.ReadAll(st)
			if err != nil {
				errCh <- err
				return
			}
			if len(resp) != 32+payloadSize || !bytes.Equal(resp[:32], wantSum[:]) || !bytes.Equal(resp[32:], payload) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("stream error: %v", err)
	}
}

func TestEndToEndSOCKS5AndHTTPAndUDP(t *testing.T) {
	// Target HTTP server
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-through-veil22"))
	}))
	defer httpTarget.Close()

	// Target UDP echo server
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, ra, rerr := udpTarget.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), ra)
		}
	}()

	// Local Veil22 direct-aead server for fast pool test
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	u := transport.NewUserEntry("test", psk)
	scfg := &transport.DirectServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   psk,
		Users:         map[[6]byte]transport.UserEntry{u.ID: u},
		PaddingScheme: padding.MustDefault(),
	}
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	go func() {
		for {
			c, err := srvLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, _, err := transport.AcceptDirect(conn, scfg)
				if err != nil {
					return
				}
				mux.NewSession(rc, mux.SessionOptions{
					OnStream: func(st *mux.Stream) {
						socks5.RelayServerStream(st, 5*time.Second, 5*time.Second, false)
					},
				})
			}(c)
		}
	}()

	pool := mux.NewPool(mux.PoolConfig{
		MaxStreamsPerSession: 16,
		MinIdleSessions:      1,
		IdleTimeout:          2 * time.Second,
		CheckInterval:        500 * time.Millisecond,
		InnerTLSShaping:      true,
		Dial: func(ctx context.Context, cur *padding.Scheme) (*transport.RecordConn, *padding.Scheme, error) {
			rc, res, derr := transport.DialDirect(ctx, &transport.DirectClientConfig{
				ServerAddr:      srvLn.Addr().String(),
				ServerPublicKey: priv.PublicKey(),
				IdentityPSK:     psk,
				UserPSK:         psk,
				EnablePQ:        true,
				PaddingScheme:   cur,
			})
			if derr != nil {
				return nil, nil, derr
			}
			return rc, res.UpdatedScheme, nil
		},
	})
	defer pool.Close()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		_ = (&socks5.MixedServer{Dialer: pool}).Serve(proxyLn)
	}()

	// 1. Plain HTTP proxy test
	proxyURL, _ := url.Parse("http://" + proxyLn.Addr().String())
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := hc.Get(httpTarget.URL)
	if err != nil {
		t.Fatalf("HTTP proxy GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello-through-veil22" {
		t.Fatalf("HTTP proxy body = %q", body)
	}

	// 2. SOCKS5 CONNECT test (reuses same pooled outer session!)
	s5, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s5.Close()
	_, _ = s5.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	_, _ = io.ReadFull(s5, authRep[:])
	if authRep != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 auth reply: %x", authRep)
	}
	tu, _ := url.Parse(httpTarget.URL)
	ta, _ := addr.Parse(tu.Host)
	tab, _ := ta.Marshal()
	_, _ = s5.Write(append([]byte{0x05, 0x01, 0x00}, tab...))
	var repHdr [10]byte
	_, _ = io.ReadFull(s5, repHdr[:])
	if repHdr[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed rep=%d", repHdr[1])
	}
	_, _ = s5.Write([]byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	s5Resp, _ := io.ReadAll(s5)
	if !bytes.Contains(s5Resp, []byte("hello-through-veil22")) {
		t.Fatalf("SOCKS5 response missing body: %q", s5Resp)
	}

	// Verify LIFO session multiplexing reused ONE outer session!
	if pool.SessionCount() != 1 {
		t.Fatalf("expected 1 reused multiplexed session, got %d", pool.SessionCount())
	}

	// 3. SOCKS5 UDP ASSOCIATE end-to-end test
	uCtrl, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer uCtrl.Close()
	_, _ = uCtrl.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(uCtrl, authRep[:])
	_, _ = uCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var uRep [3]byte
	_, _ = io.ReadFull(uCtrl, uRep[:])
	if uRep[1] != 0x00 {
		t.Fatalf("SOCKS5 UDP ASSOCIATE failed rep=%d", uRep[1])
	}
	relayAddr, err := addr.ReadFrom(uCtrl)
	if err != nil {
		t.Fatal(err)
	}
	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localUDP.Close()
	dstAB, _ := addr.FromUDPAddr(udpTarget.LocalAddr().(*net.UDPAddr)).Marshal()
	dgram := append(append([]byte{0, 0, 0}, dstAB...), []byte("ping-udp-veil22")...)
	_, _ = localUDP.WriteToUDP(dgram, &net.UDPAddr{IP: relayAddr.IP.AsSlice(), Port: int(relayAddr.Port)})
	_ = localUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
	rbuf := make([]byte, 2048)
	rn, _, err := localUDP.ReadFromUDP(rbuf)
	if err != nil {
		t.Fatalf("SOCKS5 UDP read failed: %v", err)
	}
	_, consumed, err := addr.Decode(rbuf[3:rn])
	if err != nil {
		t.Fatal(err)
	}
	if got := string(rbuf[3+consumed : rn]); got != "ECHO:ping-udp-veil22" {
		t.Fatalf("UDP echo mismatch: %q", got)
	}
	_ = binary.BigEndian
}
