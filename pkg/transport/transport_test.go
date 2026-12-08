package transport_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/tlsrecord"
	"veil22/pkg/transport"
)

const testDecoyBody = "GENUINE DECOY WEBSITE RESPONSE 200 OK"

type localDecoy struct {
	addr     string
	rootPool *x509.CertPool
	sni      string
	hits     atomic.Int64
	lastPath atomic.Value
	closeFn  func()
}

func startLocalDecoy(t *testing.T, sni string) *localDecoy {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{sni},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	d := &localDecoy{rootPool: pool, sni: sni}
	d.lastPath.Store("")

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	tlsCfg := &tls.Config{
		Certificates:           []tls.Certificate{tlsCert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: false, // Emit genuine TLS 1.3 NewSessionTicket records!
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.addr = rawLn.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		d.hits.Add(1)
		d.lastPath.Store(r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(testDecoyBody))
	})
	srv := &http.Server{Handler: mux, TLSConfig: tlsCfg}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	go func() { _ = srv.Serve(tlsLn) }()
	d.closeFn = func() {
		_ = srv.Close()
		_ = rawLn.Close()
	}
	t.Cleanup(d.closeFn)
	return d
}

type testServer struct {
	addr      string
	cfg       *transport.PhantomServerConfig
	fallbacks atomic.Int64
	accepted  atomic.Int64
	lastRes   atomic.Value
	ln        net.Listener
}

func startPhantomServer(t *testing.T, decoyAddr, sni string, pad *padding.Scheme) (*testServer, [32]byte, [32]byte) {
	t.Helper()
	priv, err := vcrypto.GenerateX25519()
	if err != nil {
		t.Fatal(err)
	}
	iPSK, err := vcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	alicePSK, err := vcrypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	alice := transport.NewUserEntry("alice", alicePSK)
	cfg := &transport.PhantomServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   iPSK,
		Users:         map[[6]byte]transport.UserEntry{alice.ID: alice},
		ServerNames:   map[string]bool{sni: true},
		DecoyAddr:     decoyAddr,
		PaddingScheme: pad,
		NSTGrace:      120 * time.Millisecond,
		NSTAfterFirst: 25 * time.Millisecond,
		NSTMaxGrace:   250 * time.Millisecond,
		Replay:        vcrypto.NewReplayFilter(60*time.Second, 10000),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{addr: ln.Addr().String(), cfg: cfg, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, res, err := transport.AcceptPhantom(context.Background(), conn, cfg)
				if errors.Is(err, transport.ErrFallbackHandled) {
					ts.fallbacks.Add(1)
					return
				}
				if err != nil {
					return
				}
				ts.accepted.Add(1)
				ts.lastRes.Store(res)
				defer rc.Close()
				// Echo records back for transport verification.
				for {
					pt, rerr := rc.ReadRecord()
					if rerr != nil {
						return
					}
					if werr := rc.WriteRecord(pt); werr != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ts, iPSK, alicePSK
}

func TestPhantomFingerprintsAndCiphersAndNST(t *testing.T) {
	decoy := startLocalDecoy(t, "decoy.example.test")
	strictPad, _ := padding.Preset("strict")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, strictPad)

	cases := []struct {
		name   string
		fp     string
		cipher vcrypto.CipherID
		pq     bool
	}{
		{"chrome-133-pq-aes256", "chrome", vcrypto.CipherAES256GCM, true},
		{"chrome-120-pq-aes128", "chrome120", vcrypto.CipherAES128GCM, true},
		{"firefox-pq-chacha20", "firefox", vcrypto.CipherChaCha20Poly1305, true},
		{"safari-nopq-aes256", "safari", vcrypto.CipherAES256GCM, false},
		{"ios-pq-aes128", "ios", vcrypto.CipherAES128GCM, true},
		{"randomized-pq-aes256", "randomized", vcrypto.CipherAES256GCM, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, res, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
				ServerAddr:      ts.addr,
				ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
				IdentityPSK:     iPSK,
				UserPSK:         alicePSK,
				SNI:             decoy.sni,
				Fingerprint:     tc.fp,
				CipherID:        tc.cipher,
				EnablePQ:        tc.pq,
				PaddingScheme:   padding.MustDefault(), // differs from server's strict -> tests dynamic push!
				RootCAs:         decoy.rootPool,
			})
			if err != nil {
				t.Fatalf("DialPhantom(%s): %v", tc.name, err)
			}
			defer rc.CloseWithAlert()

			if res.PQEnabled != tc.pq {
				t.Fatalf("PQEnabled=%v want %v", res.PQEnabled, tc.pq)
			}
			if res.UpdatedScheme == nil || res.UpdatedScheme.Digest != strictPad.Digest {
				t.Fatalf("expected server to push strict padding scheme in ServerSwitch")
			}
			if res.NSTRelayed < 1 {
				t.Fatalf("expected at least 1 genuine relayed NewSessionTicket from TLS 1.3 decoy, got %d", res.NSTRelayed)
			}

			msg := []byte("veil22-echo-" + tc.name)
			if err := rc.WriteRecord(msg); err != nil {
				t.Fatal(err)
			}
			got, err := rc.ReadRecord()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got %q want %q", got, msg)
			}
		})
	}
}

func TestActiveProbingAndFallbackZeroOracle(t *testing.T) {
	decoy := startLocalDecoy(t, "decoy.example.test")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, padding.MustDefault())

	// 1. Standard HTTPS probe must see genuine decoy certificate and exact HTTP 200 body.
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    decoy.rootPool,
				ServerName: decoy.sni,
			},
		},
	}
	resp, err := hc.Get("https://" + ts.addr + "/probe-check")
	if err != nil {
		t.Fatalf("HTTPS probe failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != testDecoyBody {
		t.Fatalf("unexpected decoy probe response: %d %q", resp.StatusCode, string(body))
	}
	// Unauthenticated probe must NOT pollute replay cache!
	if ts.cfg.Replay.Len() != 0 {
		t.Fatalf("replay cache polluted by unauthenticated probe: len=%d", ts.cfg.Replay.Len())
	}

	// 2. Non-TLS 1-byte active probe must splice immediately without hanging.
	c, err := net.DialTimeout("tcp", ts.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("G")) // single non-TLS byte
	_, _ = c.Write([]byte("ET / HTTP/1.0\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 256)
	_, _ = c.Read(tmp) // decoy returns TLS record alert or closes
	_ = c.Close()

	// 3. Expired timestamp (-90s) -> server falls back silently, client detects decoy & sends benign cover GET!
	hitsBefore := decoy.hits.Load()
	_, _, err = transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      ts.addr,
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         alicePSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		SpiderPath:      "/expired-cover",
		RootCAs:         decoy.rootPool,
		Now:             func() time.Time { return time.Now().Add(-90 * time.Second) },
	})
	if !errors.Is(err, transport.ErrDecoyFallbackDetected) {
		t.Fatalf("expected ErrDecoyFallbackDetected for expired clock, got %v", err)
	}
	if decoy.hits.Load() <= hitsBefore || decoy.lastPath.Load().(string) != "/expired-cover" {
		t.Fatalf("expected client to emit benign cover request /expired-cover, lastPath=%v", decoy.lastPath.Load())
	}

	// 4. Wrong iPSK -> falls back cleanly, zero replay cache pollution.
	wrongPSK, _ := vcrypto.GeneratePSK()
	_, _, err = transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      ts.addr,
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     wrongPSK,
		UserPSK:         alicePSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		SpiderPath:      "/wrong-key-cover",
		RootCAs:         decoy.rootPool,
	})
	if !errors.Is(err, transport.ErrDecoyFallbackDetected) {
		t.Fatalf("expected ErrDecoyFallbackDetected for wrong iPSK, got %v", err)
	}
	if ts.cfg.Replay.Len() != 0 {
		t.Fatalf("replay cache polluted by wrong-key attempt: len=%d", ts.cfg.Replay.Len())
	}
}

func TestActiveMITMHijackDetection(t *testing.T) {
	// Simulate GFW diverting client TCP directly to the REAL decoy server (ShadowTLS #30 attack).
	decoy := startLocalDecoy(t, "decoy.example.test")
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()

	_, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      decoy.addr, // diverted straight to real decoy!
		ServerPublicKey: priv.PublicKey(),
		IdentityPSK:     psk,
		UserPSK:         psk,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		SpiderPath:      "/mitm-cover",
		RootCAs:         decoy.rootPool,
	})
	if !errors.Is(err, transport.ErrDecoyFallbackDetected) {
		t.Fatalf("MITM hijack not caught! got %v", err)
	}
	if decoy.hits.Load() != 1 || decoy.lastPath.Load().(string) != "/mitm-cover" {
		t.Fatalf("expected benign cover GET /mitm-cover on hijack, hits=%d path=%v", decoy.hits.Load(), decoy.lastPath.Load())
	}
}

func TestClientHelloReplayRejectedToFallback(t *testing.T) {
	decoy := startLocalDecoy(t, "decoy.example.test")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, padding.MustDefault())

	// Capture client's exact ClientHello via a tiny MITM tap.
	var capturedCH []byte
	var capMu sync.Mutex
	rc, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      ts.addr,
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         alicePSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		RootCAs:         decoy.rootPool,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, derr := net.Dial(network, addr)
			if derr != nil {
				return nil, derr
			}
			return &writeTapConn{Conn: c, onFirst: func(b []byte) {
				capMu.Lock()
				capturedCH = append([]byte(nil), b...)
				capMu.Unlock()
			}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()

	if len(capturedCH) < 50 {
		t.Fatalf("failed to capture ClientHello (len=%d)", len(capturedCH))
	}
	acceptedBefore := ts.accepted.Load()
	fallbacksBefore := ts.fallbacks.Load()

	// Replay the EXACT captured ClientHello immediately!
	repConn, err := net.DialTimeout("tcp", ts.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = repConn.Write(capturedCH)
	_ = repConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Must receive a genuine TLS ServerHello from decoy (transparent splice, NOT RST!).
	rec, err := tlsrecord.ReadRecord(repConn, tlsrecord.MaxCiphertextLen)
	_ = repConn.Close()
	if err != nil || rec.Type() != tlsrecord.TypeHandshake {
		t.Fatalf("replayed ClientHello did not receive genuine fallback ServerHello: err=%v type=%x", err, rec.Type())
	}
	time.Sleep(80 * time.Millisecond)
	if ts.accepted.Load() != acceptedBefore {
		t.Fatal("replayed ClientHello was accepted as a valid session!")
	}
	if ts.fallbacks.Load() <= fallbacksBefore {
		t.Fatal("replayed ClientHello was not routed through decoy fallback!")
	}
}

func TestRecordTamperEmits24ByteAlert(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	psk, _ := vcrypto.GeneratePSK()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, psk[:], nil, psk[:], psk[:], psk[:], psk[:])
	clientRC, _ := transport.NewRecordConn(c1, transport.FramingTLS13, keys, true)
	serverRC, _ := transport.NewRecordConn(c2, transport.FramingTLS13, keys, false)

	// Send tampered TLS 1.3 AppData directly onto c1.
	bad := make([]byte, 5+32)
	bad[0], bad[1], bad[2] = 0x17, 0x03, 0x03
	bad[3], bad[4] = 0x00, 0x20
	_, _ = rand.Read(bad[5:])

	alertCh := make(chan []byte, 1)
	go func() {
		_, _ = c1.Write(bad)
		buf := make([]byte, 64)
		_ = c1.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := c1.Read(buf)
		alertCh <- buf[:n]
	}()

	if _, err := serverRC.ReadRecord(); !errors.Is(err, transport.ErrRecordAuthFailed) {
		t.Fatalf("expected ErrRecordAuthFailed, got %v", err)
	}
	alert := <-alertCh
	if len(alert) != 24 || alert[0] != 0x17 || alert[1] != 0x03 || alert[2] != 0x03 || alert[3] != 0x00 || alert[4] != 0x13 {
		t.Fatalf("expected exact 24-byte encrypted TLS 1.3 Alert record, got len=%d hdr=%x", len(alert), alert[:min(5, len(alert))])
	}
	_ = clientRC.Close()
}

func TestDirectAEADRoundtripAndAntiReplay(t *testing.T) {
	priv, _ := vcrypto.GenerateX25519()
	iPSK, _ := vcrypto.GeneratePSK()
	uPSK, _ := vcrypto.GeneratePSK()
	u := transport.NewUserEntry("relay-user", uPSK)
	scfg := &transport.DirectServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   iPSK,
		Users:         map[[6]byte]transport.UserEntry{u.ID: u},
		PaddingScheme: padding.MustDefault(),
		Replay:        vcrypto.NewReplayFilter(60*time.Second, 1024),
		CloseStrategy: transport.CloseFINDrain,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, _, err := transport.AcceptDirect(conn, scfg)
				if err != nil {
					return
				}
				defer rc.Close()
				for {
					pt, rerr := rc.ReadRecord()
					if rerr != nil {
						return
					}
					_ = rc.WriteRecord(pt)
				}
			}(c)
		}
	}()

	rc, res, err := transport.DialDirect(context.Background(), &transport.DirectClientConfig{
		ServerAddr:      ln.Addr().String(),
		ServerPublicKey: priv.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         uPSK,
		CipherID:        vcrypto.CipherAES128GCM,
		EnablePQ:        true,
	})
	if err != nil {
		t.Fatalf("DialDirect: %v", err)
	}
	defer rc.Close()
	if !res.PQEnabled {
		t.Fatal("expected PQ enabled on direct-aead")
	}
	if err := rc.WriteRecord([]byte("ix-relay-ok")); err != nil {
		t.Fatal(err)
	}
	got, err := rc.ReadRecord()
	if err != nil || string(got) != "ix-relay-ok" {
		t.Fatalf("got %q err=%v", got, err)
	}

	// Garbage probe must receive clean EOF (FIN+drain), not RST panic, and not pollute replay filter.
	beforeLen := scfg.Replay.Len()
	probe, _ := net.Dial("tcp", ln.Addr().String())
	_, _ = probe.Write([]byte("X"))
	_ = probe.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, perr := probe.Read(buf)
	_ = probe.Close()
	if !errors.Is(perr, io.EOF) {
		t.Fatalf("expected clean FIN (EOF) for uniform close on 1-byte probe, got %v", perr)
	}
	if scfg.Replay.Len() != beforeLen {
		t.Fatal("garbage probe polluted direct-aead replay filter")
	}
}

type writeTapConn struct {
	net.Conn
	once    sync.Once
	onFirst func([]byte)
}

func (w *writeTapConn) Write(b []byte) (int, error) {
	w.once.Do(func() { w.onFirst(b) })
	return w.Conn.Write(b)
}

func TestMultiUserSinglePortAndUnknownUserFallback(t *testing.T) {
	decoy := startLocalDecoy(t, "multi.example.test")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, padding.MustDefault())

	bobPSK, _ := vcrypto.GeneratePSK()
	bob := transport.NewUserEntry("bob", bobPSK)
	ts.cfg.Users[bob.ID] = bob

	for _, tc := range []struct {
		name string
		psk  [32]byte
	}{
		{"alice", alicePSK},
		{"bob", bobPSK},
	} {
		rc, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
			ServerAddr:      ts.addr,
			ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
			IdentityPSK:     iPSK,
			UserPSK:         tc.psk,
			SNI:             decoy.sni,
			Fingerprint:     "chrome",
			EnablePQ:        true,
			RootCAs:         decoy.rootPool,
		})
		if err != nil {
			t.Fatalf("user %s dial failed: %v", tc.name, err)
		}
		_ = rc.Close()
		time.Sleep(20 * time.Millisecond)
		got := ts.lastRes.Load().(*transport.HandshakeResult)
		if got.User.Name != tc.name {
			t.Fatalf("server identified user %q, want %q", got.User.Name, tc.name)
		}
	}

	// Valid iPSK + unknown uPSK must silently fall back to decoy without exposing proxy.
	strangerPSK, _ := vcrypto.GeneratePSK()
	_, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      ts.addr,
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         strangerPSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		SpiderPath:      "/stranger",
		RootCAs:         decoy.rootPool,
	})
	if !errors.Is(err, transport.ErrDecoyFallbackDetected) {
		t.Fatalf("unknown user with valid iPSK should fall back to decoy, got %v", err)
	}
}

func TestMITMServerRandomBitFlipFailsLikeChrome(t *testing.T) {
	decoy := startLocalDecoy(t, "flip.example.test")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, padding.MustDefault())

	// Inline MITM flipping 1 bit of ServerHello.Random on the wire.
	mitmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mitmLn.Close()
	go func() {
		cli, err := mitmLn.Accept()
		if err != nil {
			return
		}
		defer cli.Close()
		srv, err := net.Dial("tcp", ts.addr)
		if err != nil {
			return
		}
		defer srv.Close()
		go io.Copy(srv, cli)
		buf := make([]byte, 32*1024)
		first := true
		for {
			n, rerr := srv.Read(buf)
			if n > 0 {
				if first && n > 20 && buf[0] == tlsrecord.TypeHandshake && buf[5] == tlsrecord.HandshakeServerHello {
					buf[15] ^= 0x01 // flip 1 bit inside ServerHello.Random!
					first = false
				}
				_, _ = cli.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()

	_, _, err = transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      mitmLn.Addr().String(),
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         alicePSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		RootCAs:         decoy.rootPool,
	})
	if err == nil || errors.Is(err, transport.ErrDecoyFallbackDetected) {
		t.Fatalf("expected standard TLS handshake failure on flipped ServerRandom, got %v", err)
	}
}

func TestClientHelloTamperRejectedByAAD(t *testing.T) {
	decoy := startLocalDecoy(t, "aad.example.test")
	ts, iPSK, alicePSK := startPhantomServer(t, decoy.addr, decoy.sni, padding.MustDefault())

	// Inline MITM flipping 1 bit inside ClientHello.Random[0] (covered by SessionID AEAD AAD).
	mitmLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer mitmLn.Close()
	go func() {
		cli, err := mitmLn.Accept()
		if err != nil {
			return
		}
		defer cli.Close()
		srv, err := net.Dial("tcp", ts.addr)
		if err != nil {
			return
		}
		defer srv.Close()
		go io.Copy(cli, srv)
		buf := make([]byte, 32*1024)
		first := true
		for {
			n, rerr := cli.Read(buf)
			if n > 0 {
				if first && n > 20 && buf[0] == tlsrecord.TypeHandshake {
					buf[12] ^= 0x80 // flip 1 bit in ClientRandom
					first = false
				}
				_, _ = srv.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()

	_, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      mitmLn.Addr().String(),
		ServerPublicKey: ts.cfg.PrivateKey.PublicKey(),
		IdentityPSK:     iPSK,
		UserPSK:         alicePSK,
		SNI:             decoy.sni,
		Fingerprint:     "chrome",
		RootCAs:         decoy.rootPool,
	})
	if err == nil {
		t.Fatal("tampered ClientHello must not authenticate")
	}
	if ts.accepted.Load() != 0 {
		t.Fatal("server accepted tampered ClientHello!")
	}
	if ts.cfg.Replay.Len() != 0 {
		t.Fatal("tampered ClientHello polluted replay cache!")
	}
}
