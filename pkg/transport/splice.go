package transport

import (
	"io"
	"net"
	"sync"
	"time"
)

type closeWriter interface {
	CloseWrite() error
}

var spliceBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// PrefixedConn replays unread prefix bytes before reading from the underlying net.Conn.
type PrefixedConn struct {
	net.Conn
	prefix []byte
}

func NewPrefixedConn(conn net.Conn, prefix []byte) *PrefixedConn {
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &PrefixedConn{Conn: conn, prefix: cp}
}

func (p *PrefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *PrefixedConn) CloseWrite() error {
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// SpliceFallback performs a transparent, zero-oracle bidirectional TCP relay
// between an unauthenticated/probing client and the genuine decoy server.
// Any already-read bytes in prefix are sent verbatim to decoy first.
func SpliceFallback(client, decoy net.Conn, prefix []byte) {
	_ = client.SetDeadline(time.Time{})
	_ = decoy.SetDeadline(time.Time{})

	defer client.Close()
	defer decoy.Close()

	if len(prefix) > 0 {
		if _, err := decoy.Write(prefix); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		var err error
		if _, isTCP := dst.(*net.TCPConn); isTCP {
			_, err = io.Copy(dst, src)
		} else {
			bp := spliceBufPool.Get().(*[]byte)
			_, err = io.CopyBuffer(dst, src, *bp)
			spliceBufPool.Put(bp)
		}
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = dst.Close()
	}

	go copyHalf(decoy, client)
	go copyHalf(client, decoy)
	wg.Wait()
}

// CloseStrategy mirrors Shadowsocks 2022 SIP022 §3.1.4 uniform close strategies
// to eliminate TCP byte-consumption RST oracles on direct-aead connections.
type CloseStrategy int

const (
	// CloseFINDrain sends shutdown(SHUT_WR) and drains incoming data (bounded) before close.
	CloseFINDrain CloseStrategy = iota
	// CloseUniformRST sets SO_LINGER(0) and closes immediately to always send RST.
	CloseUniformRST
)

func UniformClose(conn net.Conn, strategy CloseStrategy) {
	if conn == nil {
		return
	}
	if strategy == CloseUniformRST {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = conn.Close()
		return
	}
	// Default: FIN + bounded drain with short deadline so active probers cannot
	// distinguish how many bytes were read by observing FIN vs RST.
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.CopyN(io.Discard, conn, 256*1024)
	_ = conn.Close()
}
