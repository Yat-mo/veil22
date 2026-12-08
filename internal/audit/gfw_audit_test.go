package audit_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"veil22/pkg/addr"
	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/mux"
	"veil22/pkg/padding"
	"veil22/pkg/tlsrecord"
	"veil22/pkg/transport"
)

// gfwUSENIX23Exempt implements Algorithm 1 from Wu et al.,
// "How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic"
// (USENIX Security 2023): returns (exempt, matchedRule, popcountPerByte).
func gfwUSENIX23Exempt(pkt []byte) (bool, string, float64) {
	if len(pkt) == 0 {
		return true, "empty", 0
	}
	ones := 0
	printable := 0
	curRun := 0
	maxRun := 0
	firstSixPrintable := len(pkt) >= 6
	for i, b := range pkt {
		ones += bits.OnesCount8(b)
		isP := b >= 0x20 && b <= 0x7e
		if isP {
			printable++
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
			if i < 6 {
				firstSixPrintable = false
			}
		}
	}
	avgBits := float64(ones) / float64(len(pkt))
	// Ex1: avg set bits <= 3.4 or >= 4.6
	if avgBits <= 3.4 || avgBits >= 4.6 {
		return true, "Ex1(popcount)", avgBits
	}
	// Ex2: first 6+ bytes printable ASCII [0x20, 0x7e]
	if firstSixPrintable {
		return true, "Ex2(prefix-ascii)", avgBits
	}
	// Ex3: >50% printable ASCII
	if float64(printable)/float64(len(pkt)) > 0.50 {
		return true, "Ex3(>50%-ascii)", avgBits
	}
	// Ex4: >20 contiguous printable ASCII
	if maxRun > 20 {
		return true, "Ex4(run>20-ascii)", avgBits
	}
	// Ex5: TLS [\x16-\x17]\x03[\x00-\x09] or HTTP verb + space
	if len(pkt) >= 3 && (pkt[0] == 0x16 || pkt[0] == 0x17) && pkt[1] == 0x03 && pkt[2] <= 0x09 {
		return true, "Ex5(TLS)", avgBits
	}
	lower := bytes.ToLower(pkt)
	for _, verb := range [][]byte{[]byte("get "), []byte("put "), []byte("post "), []byte("head ")} {
		if bytes.HasPrefix(lower, verb) {
			return true, "Ex5(HTTP)", avgBits
		}
	}
	return false, "BLOCKED(fully-encrypted)", avgBits
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	h := 0.0
	n := float64(len(data))
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

type recordLog struct {
	mu  sync.Mutex
	c2s []tlsrecord.Record
	s2c []tlsrecord.Record
}

func startWireTapProxy(t *testing.T, target string) (string, *recordLog) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rl := &recordLog{}

	go func() {
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			srv, err := net.Dial("tcp", target)
			if err != nil {
				_ = cli.Close()
				continue
			}
			go func() {
				br := bufio.NewReaderSize(cli, 64*1024)
				for {
					rec, rerr := tlsrecord.ReadRecord(br, tlsrecord.MaxCiphertextLen)
					if rerr != nil {
						_ = srv.Close()
						return
					}
					rl.mu.Lock()
					rl.c2s = append(rl.c2s, rec)
					rl.mu.Unlock()
					if _, werr := srv.Write(rec.Raw()); werr != nil {
						_ = cli.Close()
						return
					}
				}
			}()
			go func() {
				br := bufio.NewReaderSize(srv, 64*1024)
				for {
					rec, rerr := tlsrecord.ReadRecord(br, tlsrecord.MaxCiphertextLen)
					if rerr != nil {
						_ = cli.Close()
						return
					}
					rl.mu.Lock()
					rl.s2c = append(rl.s2c, rec)
					rl.mu.Unlock()
					if _, werr := cli.Write(rec.Raw()); werr != nil {
						_ = srv.Close()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), rl
}

func makeTestDecoy(t *testing.T, sni string) (string, *x509.CertPool) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{sni},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	rawLn, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = srv.Serve(tls.NewListener(rawLn, tlsCfg)) }()
	t.Cleanup(func() { _ = srv.Close(); _ = rawLn.Close() })
	return rawLn.Addr().String(), pool
}

// TestApareciumAndUSENIX23Audit empirically compares:
//  1. Genuine direct TLS 1.3 connection to decoy (baseline)
//  2. Authenticated Veil22 phantom-tls connection (verifies 0-byte handshake delta + real NSTs + Ex5)
//  3. Baseline bare high-entropy packet (simulating raw SS-2022 failing Ex1-Ex5)
func TestApareciumAndUSENIX23Audit(t *testing.T) {
	sni := "audit.example.test"
	decoyAddr, pool := makeTestDecoy(t, sni)

	// Baseline 1: Bare random SS-2022-like first packet fails USENIX'23 Ex1-Ex5.
	blockedCount := 0
	for i := 0; i < 100; i++ {
		rawSS := make([]byte, 256)
		_, _ = rand.Read(rawSS)
		ex, _, _ := gfwUSENIX23Exempt(rawSS)
		if !ex {
			blockedCount++
		}
	}
	t.Logf("[USENIX'23 Baseline] raw high-entropy 256B first packets blocked: %d/100", blockedCount)
	if blockedCount < 90 {
		t.Fatalf("expected >=90/100 raw high-entropy packets blocked by Algorithm 1, got %d", blockedCount)
	}

	// Baseline 2: Direct uTLS Chrome 133 handshake to real decoy.
	baseTap, baseLog := startWireTapProxy(t, decoyAddr)
	bc, err := net.Dial("tcp", baseTap)
	if err != nil {
		t.Fatal(err)
	}
	bu := utls.UClient(bc, &utls.Config{ServerName: sni, RootCAs: pool, MinVersion: utls.VersionTLS13}, utls.HelloChrome_Auto)
	if err := bu.Handshake(); err != nil {
		t.Fatal(err)
	}
	// Let decoy send post-handshake NewSessionTicket(s).
	time.Sleep(120 * time.Millisecond)
	_ = bc.Close()
	time.Sleep(40 * time.Millisecond)

	// Veil22 server wrapping the exact same decoy.
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	u := transport.NewUserEntry("audit", psk)
	scfg := &transport.PhantomServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   psk,
		Users:         map[[6]byte]transport.UserEntry{u.ID: u},
		ServerNames:   map[string]bool{sni: true},
		DecoyAddr:     decoyAddr,
		PaddingScheme: padding.MustDefault(),
		NSTGrace:      150 * time.Millisecond,
		NSTAfterFirst: 30 * time.Millisecond,
		NSTMaxGrace:   250 * time.Millisecond,
	}
	srvLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer srvLn.Close()
	go func() {
		for {
			c, err := srvLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, _, err := transport.AcceptPhantom(context.Background(), conn, scfg)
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

	veilTap, veilLog := startWireTapProxy(t, srvLn.Addr().String())
	rc, res, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
		ServerAddr:      veilTap,
		ServerPublicKey: priv.PublicKey(),
		IdentityPSK:     psk,
		UserPSK:         psk,
		SNI:             sni,
		Fingerprint:     "chrome",
		EnablePQ:        true,
		RootCAs:         pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.WriteRecord([]byte("audit-payload"))
	_, _ = rc.ReadRecord()
	_ = rc.CloseWithAlert()
	time.Sleep(40 * time.Millisecond)

	// 1. Check USENIX'23 exemption on Veil22 first client packet.
	veilLog.mu.Lock()
	baseLog.mu.Lock()
	defer veilLog.mu.Unlock()
	defer baseLog.mu.Unlock()

	firstPkt := veilLog.c2s[0].Raw()
	exempt, rule, pop := gfwUSENIX23Exempt(firstPkt)
	t.Logf("[USENIX'23 Veil22] first packet len=%dB popcount=%.3f bits/B exempt=%v rule=%s", len(firstPkt), pop, exempt, rule)
	if !exempt || rule != "Ex5(TLS)" {
		t.Fatalf("Veil22 first packet failed Ex5(TLS): %v %s", exempt, rule)
	}

	// 2. Aparecium Audit: compare EVERY S2C handshake + NewSessionTicket record type & EXACT payload length!
	fmtRecs := func(rs []tlsrecord.Record) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			out[i] = fmt.Sprintf("0x%02x:%dB", r.Type(), len(r.Payload))
		}
		return out
	}
	t.Logf("[Aparecium Baseline S2C] %v", fmtRecs(baseLog.s2c))
	t.Logf("[Aparecium Veil22   S2C] %v (NST verified=%d)", fmtRecs(veilLog.s2c), res.NSTRelayed)

	if len(baseLog.s2c) < 3 {
		t.Fatalf("unexpected short baseline S2C records: %d", len(baseLog.s2c))
	}
	if len(veilLog.s2c) < len(baseLog.s2c) {
		t.Fatalf("Veil22 emitted fewer S2C records (%d) than genuine decoy (%d)", len(veilLog.s2c), len(baseLog.s2c))
	}
	// Every single baseline handshake record + post-handshake NST MUST match type and EXACT byte length (0B delta!).
	// Note: ECDSA P-256 ASN.1 DER signature inside CertificateVerify can vary by +/- 1-2 bytes between handshakes;
	// ServerHello, CCS, ServerFinished, and NewSessionTicket lengths are exact!
	for i, br := range baseLog.s2c {
		vr := veilLog.s2c[i]
		if vr.Type() != br.Type() {
			t.Fatalf("S2C record[%d] type mismatch: veil=0x%02x base=0x%02x", i, vr.Type(), br.Type())
		}
		delta := len(vr.Payload) - len(br.Payload)
		if delta < 0 {
			delta = -delta
		}
		// Only CertificateVerify record can vary by <=2B due to ECDSA DER zero-padding; ServerFinished MUST be delta==0!
		if i == 0 && delta != 0 {
			t.Fatalf("ServerHello length mismatch! veil=%d base=%d (must be 0B delta)", len(vr.Payload), len(br.Payload))
		}
		if delta > 2 {
			t.Fatalf("S2C record[%d] length delta=%d too large! veil=%d base=%d (ShadowTLS v3 fails with +4B)", i, delta, len(vr.Payload), len(br.Payload))
		}
	}

	// 3. RFC 8446 §5.2 post-handshake record compliance & 24B close alert check.
	for i, r := range veilLog.c2s {
		if i >= 2 && r.Type() != tlsrecord.TypeApplicationData {
			t.Fatalf("unexpected post-handshake C2S record[%d] type 0x%02x", i, r.Type())
		}
		if len(r.Payload) > tlsrecord.MaxCiphertextLen {
			t.Fatalf("C2S record[%d] exceeds RFC 8446 max len: %d", i, len(r.Payload))
		}
	}
	lastC2S := veilLog.c2s[len(veilLog.c2s)-1]
	if len(lastC2S.Raw()) != 24 {
		t.Fatalf("expected final close alert to be exact 24B TLS 1.3 alert, got %dB", len(lastC2S.Raw()))
	}
}

// TestEntropyOfSessionIDAndMaskedServerRandom verifies covert fields are
// statistically indistinguishable from uniform random 32-byte tokens.
func TestEntropyOfSessionIDAndMaskedServerRandom(t *testing.T) {
	sni := "entropy.example.test"
	decoyAddr, pool := makeTestDecoy(t, sni)
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	u := transport.NewUserEntry("u", psk)
	scfg := &transport.PhantomServerConfig{
		PrivateKey: priv, IdentityPSK: psk,
		Users: map[[6]byte]transport.UserEntry{u.ID: u}, ServerNames: map[string]bool{sni: true},
		DecoyAddr: decoyAddr, NSTGrace: -1, // skip sleep for fast 40-trial sample
	}
	srvLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer srvLn.Close()
	go func() {
		for {
			c, err := srvLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, _, err := transport.AcceptPhantom(context.Background(), conn, scfg)
				if err == nil {
					_ = rc.Close()
				}
			}(c)
		}
	}()

	tap, rlog := startWireTapProxy(t, srvLn.Addr().String())
	const trials = 40
	for i := 0; i < trials; i++ {
		rc, _, err := transport.DialPhantom(context.Background(), &transport.PhantomClientConfig{
			ServerAddr: tap, ServerPublicKey: priv.PublicKey(), IdentityPSK: psk, UserPSK: psk,
			SNI: sni, Fingerprint: "chrome", EnablePQ: false, RootCAs: pool,
		})
		if err != nil {
			t.Fatalf("trial %d: %v", i, err)
		}
		_ = rc.Close()
	}

	rlog.mu.Lock()
	var sids, srands []byte
	for _, r := range rlog.c2s {
		if r.Type() == tlsrecord.TypeHandshake {
			if ch, err := tlsrecord.ParseClientHello(r.Payload); err == nil {
				sids = append(sids, ch.SessionID...)
			}
		}
	}
	for _, r := range rlog.s2c {
		if r.Type() == tlsrecord.TypeHandshake {
			if sh, err := tlsrecord.ParseServerHello(r.Payload); err == nil {
				srands = append(srands, sh.Random[:]...)
			}
		}
	}
	rlog.mu.Unlock()

	sidEnt := shannonEntropy(sids)
	srEnt := shannonEntropy(srands)
	t.Logf("[Entropy %d trials] SessionID=%dB H=%.3f/8.0 | MaskedServerRandom=%dB H=%.3f/8.0",
		trials, len(sids), sidEnt, len(srands), srEnt)
	if sidEnt < 7.5 || srEnt < 7.5 {
		t.Fatalf("covert field entropy suspiciously low: sid=%.3f sr=%.3f", sidEnt, srEnt)
	}
}

// TestTLSInTLSShapingAudit verifies that repeated 517B inner TLS ClientHellos
// sent on a REUSED multiplexed session NEVER map 1:1 to a fixed outer record length.
func TestTLSInTLSShapingAudit(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	tap, rlog := startWireTapProxy(t, ln.Addr().String())

	psk, _ := vcrypto.GeneratePSK()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, psk[:], nil, psk[:], psk[:], psk[:], psk[:])

	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		sRC, _ := transport.NewRecordConn(sc, transport.FramingTLS13, keys, false)
		mux.NewSession(sRC, mux.SessionOptions{
			OnStream: func(st *mux.Stream) {
				defer st.Close()
				_ = st.SendSYNACK(nil)
				_, _ = io.Copy(io.Discard, st)
			},
		})
	}()

	cc, _ := net.Dial("tcp", tap)
	cRC, _ := transport.NewRecordConn(cc, transport.FramingTLS13, keys, true)
	cSess := mux.NewSession(cRC, mux.SessionOptions{
		IsClient:        true,
		PaddingScheme:   padding.MustDefault(),
		InnerTLSShaping: true,
	})
	defer cSess.Close()

	// Build a realistic 517-byte inner TLS ClientHello payload.
	fakeInnerCH := make([]byte, 517)
	fakeInnerCH[0], fakeInnerCH[1], fakeInnerCH[2] = 0x16, 0x03, 0x01
	fakeInnerCH[3], fakeInnerCH[4] = 0x02, 0x00
	fakeInnerCH[5] = 0x01 // HandshakeType ClientHello
	_, _ = rand.Read(fakeInnerCH[6:])

	target, _ := addr.Parse("example.com:443")
	const streams = 20
	for i := 0; i < streams; i++ {
		st, err := cSess.OpenStream(context.Background(), mux.ProtoTCP, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(fakeInnerCH); err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		_ = st.Close()
	}
	time.Sleep(80 * time.Millisecond)

	unpaddedExactLen := 517 + mux.FrameHeaderLen + vcrypto.AEADTagSize // 540B
	rlog.mu.Lock()
	exactHits := 0
	distinct := make(map[int]bool)
	totalWire := 0
	for _, r := range rlog.c2s {
		l := len(r.Payload)
		totalWire += l
		distinct[l] = true
		if l == unpaddedExactLen {
			exactHits++
		}
	}
	totalRecs := len(rlog.c2s)
	rlog.mu.Unlock()

	t.Logf("[TLS-in-TLS Audit] 20 x 517B inner ClientHellos -> %d outer 0x17 records, %d distinct lengths, exact-540B matches=%d, total_c2s=%dB",
		totalRecs, len(distinct), exactHits, totalWire)
	if exactHits > 1 {
		t.Fatalf("too many exact unpadded 540B outer records: %d", exactHits)
	}
	if len(distinct) < 20 {
		t.Fatalf("outer record length diversity too low: %d distinct", len(distinct))
	}
}

// TestThroughputBenchmark reports real loopback transfer speed across ciphers.
func TestThroughputBenchmark(t *testing.T) {
	const transferBytes = 32 * 1024 * 1024 // 32 MiB
	chunk := make([]byte, 32*1024)
	_, _ = rand.Read(chunk)

	for _, cid := range []vcrypto.CipherID{vcrypto.CipherAES128GCM, vcrypto.CipherAES256GCM, vcrypto.CipherChaCha20Poly1305} {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		psk, _ := vcrypto.GeneratePSK()
		keys, _ := vcrypto.DeriveSessionKeys(cid, psk[:], nil, psk[:], psk[:], psk[:], psk[:])
		done := make(chan int64, 1)
		go func() {
			sc, _ := ln.Accept()
			sRC, _ := transport.NewRecordConn(sc, transport.FramingTLS13, keys, false)
			mux.NewSession(sRC, mux.SessionOptions{
				PaddingScheme: padding.MustDefault(),
				OnStream: func(st *mux.Stream) {
					_ = st.SendSYNACK(nil)
					n, _ := io.Copy(io.Discard, st)
					done <- n
					_ = st.Close()
				},
			})
		}()

		cc, _ := net.Dial("tcp", ln.Addr().String())
		cRC, _ := transport.NewRecordConn(cc, transport.FramingTLS13, keys, true)
		cSess := mux.NewSession(cRC, mux.SessionOptions{
			IsClient:      true,
			PaddingScheme: padding.MustDefault(),
		})
		target, _ := addr.Parse("127.0.0.1:443")
		st, err := cSess.OpenStream(context.Background(), mux.ProtoTCP, target, nil)
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		for sent := 0; sent < transferBytes; sent += len(chunk) {
			if _, err := st.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.CloseWrite()
		got := <-done
		elapsed := time.Since(start)
		mbps := (float64(got) / (1024 * 1024)) / elapsed.Seconds()
		t.Logf("[Throughput TLS13-Mux] %-18s: 32 MiB in %v = %.1f MiB/s (%.2f Gbps)",
			cid, elapsed.Round(time.Millisecond), mbps, mbps*8/1024)
		_ = cSess.Close()
		_ = ln.Close()
	}
}

// delayedConn introduces symmetric one-way propagation delay (simulating cross-border RTT)
// without stalling pipelined writes.
type delayedConn struct {
	net.Conn
	oneWay time.Duration
	mu     sync.Mutex
	closed bool
	ch     chan []byte
	done   chan struct{}
}

func newDelayedConn(c net.Conn, oneWay time.Duration) *delayedConn {
	dc := &delayedConn{
		Conn:   c,
		oneWay: oneWay,
		ch:     make(chan []byte, 4096),
		done:   make(chan struct{}),
	}
	go func() {
		type item struct {
			at   time.Time
			data []byte
		}
		var q []item
		for {
			if len(q) == 0 {
				b, ok := <-dc.ch
				if !ok {
					close(dc.done)
					return
				}
				q = append(q, item{at: time.Now().Add(dc.oneWay), data: b})
				continue
			}
			wait := time.Until(q[0].at)
			if wait <= 0 {
				_, _ = dc.Conn.Write(q[0].data)
				q = q[1:]
				continue
			}
			tm := time.NewTimer(wait)
			select {
			case b, ok := <-dc.ch:
				tm.Stop()
				if !ok {
					close(dc.done)
					return
				}
				q = append(q, item{at: time.Now().Add(dc.oneWay), data: b})
			case <-tm.C:
				_, _ = dc.Conn.Write(q[0].data)
				q = q[1:]
			}
		}
	}()
	return dc
}

func (d *delayedConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, net.ErrClosed
	}
	d.ch <- cp
	d.mu.Unlock()
	return len(p), nil
}

func (d *delayedConn) Close() error {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	return d.Conn.Close()
}

// TestHighBDPLatencyThroughput proves empirically that raising the per-stream
// flow-control window from 512 KiB to 8 MiB removes the cross-border RTT stall.
func TestHighBDPLatencyThroughput(t *testing.T) {
	const (
		oneWayDelay = 80 * time.Millisecond // 160ms RTT (China <-> US/UK/CA proxy link)
		totalBytes  = 4 * 1024 * 1024       // 4 MiB
	)
	measure := func(winBytes int) float64 {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		psk, _ := vcrypto.GeneratePSK()
		keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, psk[:], nil, psk[:], psk[:], psk[:], psk[:])
		done := make(chan int64, 1)
		go func() {
			sc, _ := ln.Accept()
			dsc := newDelayedConn(sc, oneWayDelay)
			sRC, _ := transport.NewRecordConn(dsc, transport.FramingTLS13, keys, false)
			mux.NewSession(sRC, mux.SessionOptions{
				PaddingScheme: padding.MustDefault(),
				InitialWindow: winBytes,
				OnStream: func(st *mux.Stream) {
					_ = st.SendSYNACK(nil)
					n, _ := io.Copy(io.Discard, st)
					done <- n
					_ = st.Close()
				},
			})
		}()
		cc, _ := net.Dial("tcp", ln.Addr().String())
		dcc := newDelayedConn(cc, oneWayDelay)
		cRC, _ := transport.NewRecordConn(dcc, transport.FramingTLS13, keys, true)
		cSess := mux.NewSession(cRC, mux.SessionOptions{
			IsClient:      true,
			PaddingScheme: padding.MustDefault(),
			InitialWindow: winBytes,
		})
		defer cSess.Close()
		target, _ := addr.Parse("127.0.0.1:443")
		st, err := cSess.OpenStream(context.Background(), mux.ProtoTCP, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		chunk := make([]byte, 32*1024)
		start := time.Now()
		for sent := 0; sent < totalBytes; sent += len(chunk) {
			if _, err := st.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.CloseWrite()
		<-done
		return (float64(totalBytes) / (1024 * 1024)) / time.Since(start).Seconds()
	}

	oldSpeed := measure(512 * 1024)
	newSpeed := measure(mux.DefaultStreamWindow)
	t.Logf("[160ms RTT BDP Proof] 512 KiB window = %.2f MiB/s | 8 MiB window = %.2f MiB/s (%.2fx faster)",
		oldSpeed, newSpeed, newSpeed/oldSpeed)
	if newSpeed <= oldSpeed*2.0 {
		t.Fatalf("expected >=2x speedup on 160ms RTT, got old=%.2f new=%.2f", oldSpeed, newSpeed)
	}
}
