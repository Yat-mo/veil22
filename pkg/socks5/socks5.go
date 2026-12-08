package socks5

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/mux"
	"veil22/pkg/platform"
	"veil22/pkg/router"
	"veil22/pkg/stats"
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

const (
	socks5Version = 0x05
	cmdConnect    = 0x01
	cmdUDPAssoc   = 0x03
	repSuccess    = 0x00
	repFailure    = 0x01
	repNotAllowed = 0x02
	repCmdUnsup   = 0x07
)

var errRuleRejected = errors.New("blocked by routing rule")

type Dialer interface {
	OpenTCP(ctx context.Context, target addr.Addr, earlyData []byte) (*mux.Stream, error)
	OpenUDP(ctx context.Context, target addr.Addr) (*mux.Stream, error)
}

// MixedServer accepts BOTH SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP
// (CONNECT + plain HTTP proxy) on a single TCP listen address.
type MixedServer struct {
	Dialer      Dialer
	Router      *router.Router
	DialTimeout time.Duration
	UDPTimeout  time.Duration
	Stats       *stats.Counter
	OnError     func(error)
}

func (s *MixedServer) dialTCP(ctx context.Context, target addr.Addr) (net.Conn, error) {
	dec := router.Decision{Action: router.ActionProxy, Label: "proxy", Rule: "GLOBAL"}
	if s.Router != nil {
		dec = s.Router.Decide("tcp", target)
		s.Router.RecordEvent("tcp", target.String(), dec)
	}
	switch dec.Action {
	case router.ActionReject:
		return nil, errRuleRejected
	case router.ActionDirect:
		d := net.Dialer{Timeout: s.DialTimeout}
		out, err := d.DialContext(ctx, "tcp", target.String())
		if err != nil {
			return nil, err
		}
		platform.TuneTCP(out)
		return out, nil
	default:
		return s.Dialer.OpenTCP(ctx, target, nil)
	}
}

func (s *MixedServer) Serve(ln net.Listener) error {
	if s.DialTimeout <= 0 {
		s.DialTimeout = 15 * time.Second
	}
	if s.UDPTimeout <= 0 {
		s.UDPTimeout = 90 * time.Second
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(c)
	}
}

func (s *MixedServer) handleConn(c net.Conn) {
	defer c.Close()
	platform.TuneTCP(c)
	if s.Stats != nil {
		s.Stats.ConnOpen()
		defer s.Stats.ConnClose()
	}
	br := bufio.NewReaderSize(c, 32*1024)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == socks5Version {
		if err := s.handleSOCKS5(c, br); err != nil && s.OnError != nil {
			s.OnError(err)
		}
		return
	}
	if err := s.handleHTTP(c, br); err != nil && s.OnError != nil {
		s.OnError(err)
	}
}

func (s *MixedServer) handleSOCKS5(c net.Conn, br *bufio.Reader) error {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return err
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{socks5Version, 0xff})
		return errors.New("SOCKS5 client requires unsupported auth method")
	}
	if _, err := c.Write([]byte{socks5Version, 0x00}); err != nil {
		return err
	}

	var req [3]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return err
	}
	if req[0] != socks5Version {
		return errors.New("invalid SOCKS5 request version")
	}
	target, err := addr.ReadFrom(br)
	if err != nil {
		return err
	}

	switch req[1] {
	case cmdConnect:
		ctx, cancel := context.WithTimeout(context.Background(), s.DialTimeout)
		stream, derr := s.dialTCP(ctx, target)
		cancel()
		if derr != nil {
			rep := byte(repFailure)
			if errors.Is(derr, errRuleRejected) {
				rep = repNotAllowed
			}
			writeSOCKS5Reply(c, rep, addr.Addr{IP: netip.IPv4Unspecified(), Port: 0})
			if errors.Is(derr, errRuleRejected) {
				return nil
			}
			return derr
		}
		defer stream.Close()
		if err := writeSOCKS5Reply(c, repSuccess, addr.Addr{IP: netip.IPv4Unspecified(), Port: 0}); err != nil {
			return err
		}
		return PipeBidirectional(&bufConn{Conn: c, r: br}, stream)

	case cmdUDPAssoc:
		return s.handleSOCKS5UDP(c, br, target)

	default:
		writeSOCKS5Reply(c, repCmdUnsup, addr.Addr{IP: netip.IPv4Unspecified(), Port: 0})
		return fmt.Errorf("unsupported SOCKS5 cmd %d", req[1])
	}
}

func (s *MixedServer) handleSOCKS5UDP(tcpConn net.Conn, br *bufio.Reader, target addr.Addr) error {
	host, _, _ := net.SplitHostPort(tcpConn.LocalAddr().String())
	if host == "" {
		host = "127.0.0.1"
	}
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: 0})
	if err != nil {
		writeSOCKS5Reply(tcpConn, repFailure, addr.Addr{IP: netip.IPv4Unspecified(), Port: 0})
		return err
	}
	defer udpLn.Close()

	bindAddr := addr.FromUDPAddr(udpLn.LocalAddr().(*net.UDPAddr))
	if err := writeSOCKS5Reply(tcpConn, repSuccess, bindAddr); err != nil {
		return err
	}

	var (
		clientAddrMu sync.RWMutex
		clientAddr   *net.UDPAddr

		outMu       sync.Mutex
		closed      bool
		proxyStream *mux.Stream
		directConn  *net.UDPConn
		proxyInitMu sync.Mutex
		directInitM sync.Mutex
	)

	sendReply := func(src addr.Addr, payload []byte, to *net.UDPAddr) {
		if to == nil {
			clientAddrMu.RLock()
			to = clientAddr
			clientAddrMu.RUnlock()
		}
		if to == nil {
			return
		}
		ab, merr := src.Marshal()
		if merr != nil {
			return
		}
		pkt := make([]byte, 3+len(ab)+len(payload))
		copy(pkt[3:], ab)
		copy(pkt[3+len(ab):], payload)
		_, _ = udpLn.WriteToUDP(pkt, to)
	}

	closeAll := func() {
		outMu.Lock()
		closed = true
		ps := proxyStream
		dc := directConn
		outMu.Unlock()
		_ = udpLn.Close()
		if ps != nil {
			_ = ps.Close()
		}
		if dc != nil {
			_ = dc.Close()
		}
	}
	defer closeAll()

	getProxyStream := func() (*mux.Stream, error) {
		outMu.Lock()
		if closed {
			outMu.Unlock()
			return nil, net.ErrClosed
		}
		if proxyStream != nil {
			ps := proxyStream
			outMu.Unlock()
			return ps, nil
		}
		outMu.Unlock()

		proxyInitMu.Lock()
		defer proxyInitMu.Unlock()

		outMu.Lock()
		if closed {
			outMu.Unlock()
			return nil, net.ErrClosed
		}
		if proxyStream != nil {
			ps := proxyStream
			outMu.Unlock()
			return ps, nil
		}
		outMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), s.DialTimeout)
		ps, derr := s.Dialer.OpenUDP(ctx, target)
		cancel()
		if derr != nil {
			return nil, derr
		}
		outMu.Lock()
		if closed {
			outMu.Unlock()
			_ = ps.Close()
			return nil, net.ErrClosed
		}
		proxyStream = ps
		outMu.Unlock()

		// Remote proxy -> local UDP client
		go func(st *mux.Stream) {
			for {
				src, payload, rerr := st.ReadDatagram()
				if rerr != nil {
					outMu.Lock()
					if proxyStream == st {
						proxyStream = nil
					}
					outMu.Unlock()
					_ = st.Close()
					return
				}
				sendReply(src, payload, nil)
			}
		}(ps)
		return ps, nil
	}

	getDirectUDP := func() (*net.UDPConn, error) {
		outMu.Lock()
		if closed {
			outMu.Unlock()
			return nil, net.ErrClosed
		}
		if directConn != nil {
			dc := directConn
			outMu.Unlock()
			return dc, nil
		}
		outMu.Unlock()

		directInitM.Lock()
		defer directInitM.Unlock()

		outMu.Lock()
		if closed {
			outMu.Unlock()
			return nil, net.ErrClosed
		}
		if directConn != nil {
			dc := directConn
			outMu.Unlock()
			return dc, nil
		}
		outMu.Unlock()

		dc, derr := net.ListenUDP("udp", nil)
		if derr != nil {
			return nil, derr
		}
		outMu.Lock()
		if closed {
			outMu.Unlock()
			_ = dc.Close()
			return nil, net.ErrClosed
		}
		directConn = dc
		outMu.Unlock()

		// Remote direct -> local UDP client
		go func(pc *net.UDPConn) {
			rbuf := make([]byte, 65535)
			for {
				_ = pc.SetReadDeadline(time.Now().Add(s.UDPTimeout))
				n, raddr, rerr := pc.ReadFromUDP(rbuf)
				if rerr != nil {
					outMu.Lock()
					if directConn == pc {
						directConn = nil
					}
					outMu.Unlock()
					_ = pc.Close()
					return
				}
				sendReply(addr.FromUDPAddr(raddr), rbuf[:n], nil)
			}
		}(dc)
		return dc, nil
	}

	// Close UDP association when control TCP connection closes (RFC 1928 §7).
	go func() {
		_, _ = io.Copy(io.Discard, br)
		closeAll()
	}()

	// Local UDP client -> proxy or direct (with Split-DNS for CN domains in rule mode)
	dnsSem := make(chan struct{}, 32)
	buf := make([]byte, 65535)
	for {
		_ = udpLn.SetReadDeadline(time.Now().Add(s.UDPTimeout))
		n, srcAddr, rerr := udpLn.ReadFromUDP(buf)
		if rerr != nil {
			return nil
		}
		if n < 4 || buf[2] != 0 { // fragmentation unsupported per RFC 1928 practice
			continue
		}
		dst, consumed, derr := addr.Decode(buf[3:n])
		if derr != nil {
			continue
		}
		payload := buf[3+consumed : n]

		clientAddrMu.Lock()
		clientAddr = srcAddr
		clientAddrMu.Unlock()

		if s.Router != nil {
			mode := s.Router.Mode()
			// Split-DNS & AdBlock NXDOMAIN for UDP:53 queries.
			if dst.Port == 53 && (mode == router.ModeRule || mode == router.ModeDirect) {
				if qname, ok := router.ExtractDNSQueryName(payload); ok {
					dec := s.Router.DecideDomain(qname)
					if dec.Action == router.ActionReject {
						s.Router.RecordEvent("dns", qname, dec)
						if nx, ok2 := router.BuildDNSNXDomain(payload); ok2 {
							sendReply(dst, nx, srcAddr)
						}
						continue
					}
					if dec.Action == router.ActionDirect {
						cacheAns := (mode == router.ModeRule)
						select {
						case dnsSem <- struct{}{}:
							qCopy := make([]byte, len(payload))
							copy(qCopy, payload)
							dstCopy := dst
							cliCopy := srcAddr
							s.Router.RecordEvent("dns", qname, dec)
							go func() {
								defer func() { <-dnsSem }()
								qctx, qcancel := context.WithTimeout(context.Background(), 3*time.Second)
								resp, qerr := s.Router.QueryDirectDNSOpts(qctx, qCopy, cacheAns)
								qcancel()
								if qerr == nil && len(resp) >= 12 {
									// Stamp original queried dst (e.g. 1.1.1.1:53) so client/tun2socks matches 5-tuple.
									sendReply(dstCopy, resp, cliCopy)
									return
								}
								// In rule mode, fall back cleanly to proxy if local DNS fails transiently.
								if mode == router.ModeRule {
									if ps, perr := getProxyStream(); perr == nil {
										_ = ps.WriteDatagram(dstCopy, qCopy)
									}
								}
							}()
							continue
						default:
						}
					}
				}
			} else if dst.Port != 53 {
				dec := s.Router.Decide("udp", dst)
				if dec.Action == router.ActionReject {
					s.Router.RecordEvent("udp", dst.String(), dec)
					continue
				}
				if dec.Action == router.ActionDirect {
					dc, derr := getDirectUDP()
					if derr == nil {
						var udpDst *net.UDPAddr
						if dst.Domain != "" {
							resolved, rerr := net.ResolveUDPAddr("udp", dst.String())
							if rerr != nil {
								continue
							}
							udpDst = resolved
						} else {
							udpDst = &net.UDPAddr{IP: dst.IP.AsSlice(), Port: int(dst.Port)}
						}
						s.Router.RecordEvent("udp", dst.String(), dec)
						_, _ = dc.WriteToUDP(payload, udpDst)
						continue
					}
					if mode == router.ModeDirect {
						continue
					}
				}
			}
		}

		ps, perr := getProxyStream()
		if perr != nil {
			if s.OnError != nil {
				s.OnError(perr)
			}
			continue
		}
		if s.Router != nil {
			netTag := "udp"
			tgt := dst.String()
			ruleTag := "MATCH"
			if s.Router.Mode() == router.ModeGlobal {
				ruleTag = "GLOBAL"
			}
			if dst.Port == 53 {
				netTag = "dns"
				if qname, ok := router.ExtractDNSQueryName(payload); ok {
					tgt = qname
					ruleTag = s.Router.DecideDomain(qname).Rule
				}
			}
			s.Router.RecordEvent(netTag, tgt, router.Decision{Action: router.ActionProxy, Label: "proxy", Rule: ruleTag})
		}
		if werr := ps.WriteDatagram(dst, payload); werr != nil {
			outMu.Lock()
			if proxyStream == ps {
				proxyStream = nil
			}
			outMu.Unlock()
			_ = ps.Close()
		}
	}
}

func writeSOCKS5Reply(w io.Writer, rep byte, bind addr.Addr) error {
	ab, err := bind.Marshal()
	if err != nil {
		ab = []byte{addr.AtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	resp := make([]byte, 3+len(ab))
	resp[0] = socks5Version
	resp[1] = rep
	resp[2] = 0x00
	copy(resp[3:], ab)
	_, err = w.Write(resp)
	return err
}

func (s *MixedServer) handleHTTP(c net.Conn, br *bufio.Reader) error {
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if !strings.Contains(host, ":") {
		if req.Method == http.MethodConnect {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	target, err := addr.Parse(host)
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.DialTimeout)
	stream, err := s.dialTCP(ctx, target)
	cancel()
	if err != nil {
		if errors.Is(err, errRuleRejected) {
			_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
			return nil
		}
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return err
	}
	defer stream.Close()

	if req.Method == http.MethodConnect {
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return err
		}
		return PipeBidirectional(&bufConn{Conn: c, r: br}, stream)
	}

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if err := req.Write(stream); err != nil {
		return err
	}
	return PipeBidirectional(&bufConn{Conn: c, r: br}, stream)
}

type closeWriter interface {
	CloseWrite() error
}

// PipeBidirectional copies traffic in both directions honoring TCP half-close (CloseWrite).
func PipeBidirectional(a, b net.Conn) error {
	var wg sync.WaitGroup
	wg.Add(2)
	errCh := make(chan error, 2)

	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bp)
		copyBufPool.Put(bp)
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		} else {
			_ = dst.Close()
		}
		errCh <- err
	}

	go pipe(b, a)
	go pipe(a, b)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
	return nil
}

// RelayServerStream handles an inbound multiplexed TCP or UDP stream on the Veil22 server.
func RelayServerStream(st *mux.Stream, dialTimeout, udpTimeout time.Duration, blockUDP443 bool) {
	defer st.Close()
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	if udpTimeout <= 0 {
		udpTimeout = 60 * time.Second
	}

	if st.Proto() == mux.ProtoTCP {
		dialer := net.Dialer{Timeout: dialTimeout}
		out, err := dialer.Dial("tcp", st.Target().String())
		if err != nil {
			_ = st.SendSYNACK(err)
			return
		}
		platform.TuneTCP(out)
		defer out.Close()
		if err := st.SendSYNACK(nil); err != nil {
			return
		}
		_ = PipeBidirectional(st, out)
		return
	}

	if st.Proto() == mux.ProtoUDP {
		pc, err := net.ListenUDP("udp", nil)
		if err != nil {
			_ = st.SendSYNACK(err)
			return
		}
		defer pc.Close()
		if err := st.SendSYNACK(nil); err != nil {
			return
		}

		// Return packets: remote UDP socket -> client stream.
		go func() {
			buf := make([]byte, 65535)
			for {
				_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
				n, raddr, rerr := pc.ReadFromUDP(buf)
				if rerr != nil {
					_ = st.Close()
					return
				}
				if werr := st.WriteDatagram(addr.FromUDPAddr(raddr), buf[:n]); werr != nil {
					return
				}
			}
		}()

		for {
			_ = st.SetReadDeadline(time.Now().Add(udpTimeout))
			dst, payload, rerr := st.ReadDatagram()
			if rerr != nil {
				return
			}
			if blockUDP443 && dst.Port == 443 {
				// Optional QUIC drop (encourages clean HTTP/2 fallback over TCP).
				continue
			}
			var udpDst *net.UDPAddr
			if dst.Domain != "" {
				resolved, err := net.ResolveUDPAddr("udp", dst.String())
				if err != nil {
					continue
				}
				udpDst = resolved
			} else {
				udpDst = &net.UDPAddr{IP: dst.IP.AsSlice(), Port: int(dst.Port)}
			}
			_, _ = pc.WriteToUDP(payload, udpDst)
		}
	}

	_ = st.SendSYNACK(errors.New("unknown protocol"))
}

// bufConn preserves bytes already buffered in a *bufio.Reader while keeping CloseWrite.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufConn) CloseWrite() error {
	if cw, ok := b.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Keep encoding/binary referenced if expanded later.
var _ = binary.BigEndian
