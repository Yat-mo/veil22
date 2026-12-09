package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"

	"strings"
	"veil22/pkg/clientctl"
	"veil22/pkg/config"
	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/mux"
	"veil22/pkg/padding"
	"veil22/pkg/platform"
	"veil22/pkg/socks5"
	"veil22/pkg/router"
	"veil22/pkg/stats"
	"veil22/pkg/tlsrecord"
	"veil22/pkg/transport"
)

const version = "1.2.1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "keygen":
		runKeygen(os.Args[2:])
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	case "audit":
		runAudit(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("veil22 %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`Veil22 - Censorship-resistant proxy protocol (SS-2022 lineage + zero-bloat TLS 1.3 camouflage)

Usage:
  veil22 keygen  [-server host:443] [-sni example.com] [-multi]   Generate X25519 keypair, PSKs & URI
  veil22 server  -c server.json                                   Start Veil22 server
  veil22 client  -c client.json | -uri "veil22://..." [-l addr]   Start local SOCKS5 + HTTP proxy
  veil22 audit   -decoy host:443 [-sni host] [-fp chrome]         Audit a candidate decoy TLS 1.3 site
  veil22 version                                                  Print version`)
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	serverHost := fs.String("server", "YOUR_SERVER_IP:443", "Server host:port for sample URI")
	sni := fs.String("sni", "www.microsoft.com", "Decoy SNI for sample config")
	multi := fs.Bool("multi", false, "Also generate a separate per-user uPSK (multi-user mode)")
	_ = fs.Parse(args)

	priv, err := vcrypto.GenerateX25519()
	if err != nil {
		log.Fatal(err)
	}
	iPSK, err := vcrypto.GeneratePSK()
	if err != nil {
		log.Fatal(err)
	}
	uPSK := iPSK
	if *multi {
		uPSK, err = vcrypto.GeneratePSK()
		if err != nil {
			log.Fatal(err)
		}
	}

	privStr := vcrypto.EncodeKey(priv.Bytes())
	pubStr := vcrypto.EncodeKey(priv.PublicKey().Bytes())
	iStr := vcrypto.EncodeKey(iPSK[:])
	uStr := vcrypto.EncodeKey(uPSK[:])
	pq := true

	cc := &config.ClientConfig{
		Listen:          "127.0.0.1:1080",
		Server:          *serverHost,
		Mode:            config.ModePhantomTLS,
		ServerPublicKey: pubStr,
		IdentityPSK:     iStr,
		UserPSK:         uStr,
		SNI:             *sni,
		Fingerprint:     "chrome",
		Cipher:          "aes-256-gcm",
		PQ:              &pq,
		Padding:         "default",
	}

	out := map[string]any{
		"private_key":       privStr,
		"server_public_key": pubStr,
		"identity_psk":      iStr,
		"user_psk":          uStr,
		"user_id_hex":       fmt.Sprintf("%x", vcrypto.UserID(uPSK[:])),
		"uri":               cc.ToURI("Veil22"),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("c", "server.json", "Path to server JSON config")
	_ = fs.Parse(args)

	sc, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load server config: %v", err)
	}

	innerTLS := config.BoolDefault(sc.InnerTLSShaping, true)
	bulkJitter := config.BoolDefault(sc.BulkRecordJitter, false)
	maxStreams := sc.MaxStreams
	if maxStreams <= 0 {
		maxStreams = mux.DefaultMaxStreams
	}
	streamWin := mux.DefaultStreamWindow
	if sc.StreamWindowKB > 0 {
		streamWin = sc.StreamWindowKB * 1024
	}

	var (
		phantomCfg *transport.PhantomServerConfig
		directCfg  *transport.DirectServerConfig
		padScheme  *padding.Scheme
	)
	switch sc.Mode {
	case config.ModePhantomTLS:
		phantomCfg, err = sc.BuildPhantomConfig()
		if err != nil {
			log.Fatalf("invalid phantom-tls config: %v", err)
		}
		padScheme = phantomCfg.PaddingScheme
	case config.ModeDirectAEAD:
		directCfg, err = sc.BuildDirectConfig()
		if err != nil {
			log.Fatalf("invalid direct-aead config: %v", err)
		}
		padScheme = directCfg.PaddingScheme
	default:
		log.Fatalf("unsupported mode %q", sc.Mode)
	}

	ln, err := net.Listen("tcp", sc.Listen)
	if err != nil {
		log.Fatalf("listen %s: %v", sc.Listen, err)
	}
	defer ln.Close()

	log.Printf("veil22 server %s listening on %s (mode=%s decoy=%s block_udp443=%v)",
		version, ln.Addr(), sc.Mode, sc.Decoy, sc.BlockUDP443)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept error: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		platform.TuneTCP(conn)
		go func(c net.Conn) {
			var (
				rc   *transport.RecordConn
				res  *transport.HandshakeResult
				herr error
			)
			if sc.Mode == config.ModePhantomTLS {
				rc, res, herr = transport.AcceptPhantom(ctx, c, phantomCfg)
				if errors.Is(herr, transport.ErrFallbackHandled) {
					log.Printf("[fallback] %s -> spliced verbatim to decoy", c.RemoteAddr())
					return
				}
			} else {
				rc, res, herr = transport.AcceptDirect(c, directCfg)
			}
			if herr != nil {
				log.Printf("[reject] %s: %v", c.RemoteAddr(), herr)
				return
			}
			log.Printf("[session] %s user=%s cipher=%s pq=%v nst_relayed=%d sni=%s",
				c.RemoteAddr(), res.User.Name, res.CipherID, res.PQEnabled, res.NSTRelayed, res.SNI)

			sess := mux.NewSession(rc, mux.SessionOptions{
				IsClient:         false,
				PaddingScheme:    padScheme,
				InnerTLSShaping:  innerTLS,
				BulkRecordJitter: bulkJitter,
				MaxStreams:       maxStreams,
				InitialWindow:    streamWin,
				OnStream: func(st *mux.Stream) {
					socks5.RelayServerStream(st, 15*time.Second, 60*time.Second, sc.BlockUDP443)
				},
			})
			<-sess.Done()
		}(conn)
	}
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	cfgPath := fs.String("c", "", "Path to client JSON config")
	uriStr := fs.String("uri", "", "veil22:// connection URI")
	listenOverride := fs.String("l", "", "Override local SOCKS5/HTTP listen address")
	statsAddr := fs.String("stats", "", "Optional loopback JSON control API (e.g. 127.0.0.1:10809)")
	statsToken := fs.String("token", "", "Optional Bearer token for -stats control API")
	connsOverride := fs.Int("conns", 0, "Override parallel outer connections (1-16)")
	winKBOverride := fs.Int("win-kb", 0, "Override per-stream flow-control window in KiB (default 8192)")
	dnsServers := fs.String("dns", "", "Comma-separated bootstrap DNS servers (auto-used on Android)")
	routeOverride := fs.String("route", "", "Routing mode: global (proxy all), rule (split CN/LAN), or direct")
	rulesPath := fs.String("rules", "", "Optional path to JSON router options or Clash/Bettbox rules file")
	tunSocket := fs.String("tun-socket", "", "Optional Unix socket receiving Android VpnService TUN fd")
	tunMTU := fs.Int("tun-mtu", 1500, "TUN MTU when -tun-socket is used")
	_ = fs.Parse(args)

	var dnsList []string
	if *dnsServers != "" {
		dnsList = strings.Split(*dnsServers, ",")
		platform.ConfigureDNS(dnsList)
	} else {
		platform.ConfigureDNS(nil)
	}

	uriVal := *uriStr
	if uriVal == "" {
		uriVal = os.Getenv("VEIL22_URI")
	}
	tokenVal := *statsToken
	if tokenVal == "" {
		tokenVal = os.Getenv("VEIL22_STATS_TOKEN")
	}
	var (
		cc  *config.ClientConfig
		err error
	)
	if uriVal != "" {
		cc, err = config.ParseURI(uriVal)
	} else {
		path := *cfgPath
		if path == "" {
			path = "client.json"
		}
		cc, err = config.LoadClientConfig(path)
	}
	if err != nil {
		log.Fatalf("load client config: %v", err)
	}
	if cc.Mode != config.ModePhantomTLS && cc.Mode != config.ModeDirectAEAD {
		log.Fatalf("unsupported client mode %q (want %s or %s)", cc.Mode, config.ModePhantomTLS, config.ModeDirectAEAD)
	}
	if *listenOverride != "" {
		cc.Listen = *listenOverride
	}
	if *connsOverride > 0 {
		cc.PoolConnections = *connsOverride
	}
	if *winKBOverride > 0 {
		cc.StreamWindowKB = *winKBOverride
	}
	routeStr := cc.RouteMode
	if *routeOverride != "" {
		routeStr = *routeOverride
	}
	routeMode, rerr := router.ParseMode(routeStr)
	if rerr != nil {
		log.Fatalf("invalid -route: %v", rerr)
	}
	ruleOpts := router.DefaultOptions()
	if cc.RuleOptions != nil {
		ruleOpts = *cc.RuleOptions
	}
	rp := cc.RulesPath
	if *rulesPath != "" {
		rp = *rulesPath
	}
	if rp != "" {
		loaded, lerr := router.LoadOptionsFile(rp)
		if lerr != nil {
			log.Printf("[rules] warning: load %s failed (%v); using defaults", rp, lerr)
		} else {
			ruleOpts = loaded
		}
	}
	rt := router.NewWithOptions(routeMode, dnsList, ruleOpts)

	pub, iPSK, uPSK, cid, sc, err := cc.ParseKeys()
	if err != nil {
		log.Fatalf("invalid client config: %v", err)
	}
	enablePQ := config.BoolDefault(cc.PQ, true)
	innerTLS := config.BoolDefault(cc.InnerTLSShaping, true)
	bulkJitter := config.BoolDefault(cc.BulkRecordJitter, false)

	poolConns := cc.PoolConnections
	if poolConns <= 0 {
		poolConns = 1
	}
	streamWinKB := cc.StreamWindowKB
	if streamWinKB <= 0 {
		streamWinKB = mux.DefaultStreamWindow / 1024
	}
	maxStreams := cc.MaxStreamsPerSession
	if maxStreams <= 0 {
		maxStreams = 64
	}
	minIdle := cc.MinIdleSessions
	if minIdle <= 0 {
		minIdle = 1
	}
	idleTimeout := 120 * time.Second
	if cc.IdleTimeoutSec > 0 {
		idleTimeout = time.Duration(cc.IdleTimeoutSec) * time.Second
	}
	keepalive := 25 * time.Second
	if cc.KeepaliveSec > 0 {
		keepalive = time.Duration(cc.KeepaliveSec) * time.Second
	} else if cc.KeepaliveSec < 0 {
		keepalive = 0
	}

	counter := stats.New()
	logRing := &clientctl.LogRing{}
	emitLog := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		log.Println(msg)
		logRing.Add(time.Now().Format("15:04:05") + " " + msg)
	}

	pool := mux.NewPool(mux.PoolConfig{
		InitialScheme:        sc,
		PoolConnections:      poolConns,
		MaxStreamsPerSession: maxStreams,
		MinIdleSessions:      minIdle,
		StreamWindow:         streamWinKB * 1024,
		IdleTimeout:          idleTimeout,
		CheckInterval:        30 * time.Second,
		KeepaliveInterval:    keepalive,
		InnerTLSShaping:      innerTLS,
		BulkRecordJitter:     bulkJitter,
		Stats:                counter,
		Dial: func(ctx context.Context, cur *padding.Scheme) (*transport.RecordConn, *padding.Scheme, error) {
			if cc.Mode == config.ModeDirectAEAD {
				rc, res, derr := transport.DialDirect(ctx, &transport.DirectClientConfig{
					ServerAddr:      cc.Server,
					ServerPublicKey: pub,
					IdentityPSK:     iPSK,
					UserPSK:         uPSK,
					CipherID:        cid,
					EnablePQ:        enablePQ,
					PaddingScheme:   cur,
				})
				if derr != nil {
					emitLog("[dial-err] %v", derr)
					return nil, nil, derr
				}
				emitLog("[connected] direct %s cipher=%s pq=%v", cc.Server, res.CipherID, res.PQEnabled)
				return rc, res.UpdatedScheme, nil
			}
			rc, res, derr := transport.DialPhantom(ctx, &transport.PhantomClientConfig{
				ServerAddr:              cc.Server,
				ServerPublicKey:         pub,
				IdentityPSK:             iPSK,
				UserPSK:                 uPSK,
				SNI:                     cc.SNI,
				Fingerprint:             cc.Fingerprint,
				CipherID:                cid,
				EnablePQ:                enablePQ,
				PaddingScheme:           cur,
				SpiderPath:              cc.SpiderPath,
				InsecureSkipDecoyVerify: cc.InsecureSkipDecoy,
			})
			if derr != nil {
				emitLog("[dial-err] %v", derr)
				return nil, nil, derr
			}
			emitLog("[connected] %s sni=%s fp=%s cipher=%s pq=%v nst=%d",
				cc.Server, res.SNI, cc.Fingerprint, res.CipherID, res.PQEnabled, res.NSTRelayed)
			return rc, res.UpdatedScheme, nil
		},
	})
	defer pool.Close()

	ln, err := net.Listen("tcp", cc.Listen)
	if err != nil {
		log.Fatalf("listen %s: %v", cc.Listen, err)
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	tunActive := false
	if *tunSocket != "" {
		lHost, port, _ := net.SplitHostPort(ln.Addr().String())
		if lHost == "" || lHost == "0.0.0.0" {
			lHost = "127.0.0.1"
		} else if lHost == "::" {
			lHost = "::1"
		}
		socksLoopback := net.JoinHostPort(lHost, port)
		stopTun, terr := startTunFromSocket(*tunSocket, socksLoopback, *tunMTU)
		if terr != nil {
			emitLog("[tun-err] %v", terr)
			log.Fatalf("start TUN: %v", terr)
		}
		defer stopTun()
		tunActive = true
		emitLog("[tun] attached via %s (mtu=%d -> socks5://%s)", *tunSocket, *tunMTU, socksLoopback)
	}

	if *statsAddr != "" {
		fp := cc.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		ctlSrv, cerr := clientctl.Start(*statsAddr, tokenVal, clientctl.Meta{
			Version:         version,
			Mode:            cc.Mode,
			Listen:          ln.Addr().String(),
			Server:          cc.Server,
			SNI:             cc.SNI,
			Fingerprint:     fp,
			Cipher:          cid.String(),
			PQ:              enablePQ,
			PoolConnections: poolConns,
			StreamWindowKB:  streamWinKB,
			TunActive:       tunActive,
		}, pool, counter, rt, logRing, stop)
		if cerr != nil {
			log.Fatalf("start stats API %s: %v", *statsAddr, cerr)
		}
		defer ctlSrv.Close()
		emitLog("[stats] http://%s/status", ctlSrv.Addr())
	}

	cnV4Cnt, cnV6Cnt := router.TableStats()
	emitLog("veil22 client %s listening on %s -> %s (mode=%s route=%s cn_v4=%d cn_v6=%d sni=%s cipher=%s pq=%v conns=%d win=%dKiB)",
		version, ln.Addr(), cc.Server, cc.Mode, rt.Mode(), cnV4Cnt, cnV6Cnt, cc.SNI, cid, enablePQ, poolConns, streamWinKB)

	srv := &socks5.MixedServer{
		Dialer: pool,
		Router: rt,
		Stats:  counter,
		OnError: func(err error) {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				emitLog("[proxy] %v", err)
			}
		},
	}
	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve error: %v", err)
	}
}

// runAudit inspects a candidate decoy TLS server for Veil22 suitability:
// TLS 1.3 support, ALPN h2, RTT, ServerHello key_share group, and post-handshake NewSessionTicket count/lengths.
func runAudit(args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	decoy := fs.String("decoy", "", "Candidate decoy host:port (required)")
	sni := fs.String("sni", "", "SNI hostname (defaults to decoy host)")
	fp := fs.String("fp", "chrome", "uTLS fingerprint preset")
	_ = fs.Parse(args)

	if *decoy == "" {
		log.Fatal("-decoy host:port is required")
	}
	host := *sni
	if host == "" {
		h, _, err := net.SplitHostPort(*decoy)
		if err != nil {
			log.Fatalf("invalid -decoy: %v", err)
		}
		host = h
	}

	t0 := time.Now()
	raw, err := net.DialTimeout("tcp", *decoy, 8*time.Second)
	if err != nil {
		log.Fatalf("TCP dial failed: %v", err)
	}
	tcpRTT := time.Since(t0)
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))

	recTap := &recordTapConn{Conn: raw, br: bufio.NewReaderSize(raw, 32*1024)}
	uConn := utls.UClient(recTap, &utls.Config{
		ServerName: host,
		MinVersion: utls.VersionTLS13,
	}, transport.ResolveUTLSFingerprint(*fp))

	t1 := time.Now()
	if err := uConn.Handshake(); err != nil {
		log.Fatalf("TLS 1.3 handshake failed: %v", err)
	}
	hsDur := time.Since(t1)
	cs := uConn.ConnectionState()

	// Wait briefly to observe post-handshake NewSessionTicket records emitted by the decoy.
	_ = raw.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	var nstLens []int
	for i := 0; i < 6; i++ {
		rec, rerr := tlsrecord.ReadRecord(recTap.br, tlsrecord.MaxCiphertextLen)
		if rerr != nil {
			break
		}
		if rec.Type() == tlsrecord.TypeApplicationData {
			nstLens = append(nstLens, len(rec.Payload))
		}
	}

	fmt.Printf("Decoy:              %s (SNI: %s, fp: %s)\n", *decoy, host, *fp)
	fmt.Printf("TCP RTT:            %v\n", tcpRTT.Round(time.Millisecond))
	fmt.Printf("TLS Handshake:      %v\n", hsDur.Round(time.Millisecond))
	fmt.Printf("TLS Version:        0x%04x (TLS 1.3=%v)\n", cs.Version, cs.Version == utls.VersionTLS13)
	fmt.Printf("Cipher Suite:       0x%04x\n", cs.CipherSuite)
	fmt.Printf("ALPN Negotiated:    %q\n", cs.NegotiatedProtocol)
	fmt.Printf("Server S2C records: %v\n", recTap.s2cRecordLens)
	fmt.Printf("Post-HS NST lens:   %v (count=%d)\n", nstLens, len(nstLens))
	if cs.Version == utls.VersionTLS13 && cs.NegotiatedProtocol == "h2" {
		fmt.Println("Verdict:            SUITABLE (TLS 1.3 + HTTP/2 supported)")
	} else if cs.Version == utls.VersionTLS13 {
		fmt.Println("Verdict:            USABLE (TLS 1.3 supported; h2 preferred)")
	} else {
		fmt.Println("Verdict:            UNSUITABLE (requires TLS 1.3)")
	}
}

type recordTapConn struct {
	net.Conn
	br            *bufio.Reader
	cur           []byte
	s2cRecordLens []string
}

func (r *recordTapConn) Read(p []byte) (int, error) {
	if len(r.cur) == 0 {
		rec, err := tlsrecord.ReadRecord(r.br, tlsrecord.MaxCiphertextLen)
		if err != nil {
			return 0, err
		}
		r.s2cRecordLens = append(r.s2cRecordLens, fmt.Sprintf("0x%02x:%dB", rec.Type(), len(rec.Payload)))
		r.cur = rec.Raw()
	}
	n := copy(p, r.cur)
	r.cur = r.cur[n:]
	return n, nil
}
