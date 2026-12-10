package mux

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"veil22/pkg/addr"
	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/transport"
)

func BenchmarkAppendFrame(b *testing.B) {
	payload := make([]byte, 4096)
	dst := make([]byte, 0, FrameHeaderLen+len(payload))
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst = appendFrame(dst[:0], CmdPSH, 1, payload)
	}
}

func tcpPair(b *testing.B) (net.Conn, net.Conn) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	c2 := <-ch
	if c2 == nil {
		b.Fatal("accept nil")
	}
	return c1, c2
}

func benchMuxThroughput(b *testing.B, chunkSize int, jitter bool, cid vcrypto.CipherID) {
	c1, c2 := tcpPair(b)
	defer c1.Close()
	defer c2.Close()

	keys, err := vcrypto.DeriveSessionKeys(cid, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	rc1, err := transport.NewRecordConn(c1, transport.FramingDirect, keys, true)
	if err != nil {
		b.Fatal(err)
	}
	rc2, err := transport.NewRecordConn(c2, transport.FramingDirect, keys, false)
	if err != nil {
		b.Fatal(err)
	}
	off, _ := padding.Preset("off")

	type delivery struct {
		bytes int64
		err   error
	}
	srvDone := make(chan delivery, 1)
	srv := NewSession(rc2, SessionOptions{
		IsClient:         false,
		PaddingScheme:    off,
		BulkRecordJitter: jitter,
		OnStream: func(st *Stream) {
			defer st.Close()
			if err := st.SendSYNACK(nil); err != nil {
				srvDone <- delivery{err: err}
				return
			}
			n, err := io.CopyBuffer(io.Discard, st, make([]byte, 64*1024))
			srvDone <- delivery{n, err}
		},
	})
	defer srv.Close()

	cli := NewSession(rc1, SessionOptions{
		IsClient:         true,
		PaddingScheme:    off,
		BulkRecordJitter: jitter,
	})
	defer cli.Close()

	st, err := cli.OpenStream(context.Background(), ProtoTCP, addr.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 80}, nil)
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, chunkSize)
	b.SetBytes(int64(chunkSize))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
	if err := st.CloseWrite(); err != nil {
		b.Fatal(err)
	}
	got := <-srvDone
	b.StopTimer()
	if got.err != nil || got.bytes != int64(b.N)*int64(chunkSize) {
		b.Fatalf("incomplete mux delivery: bytes=%d err=%v", got.bytes, got.err)
	}
}

func BenchmarkMuxThroughput64K_AES256(b *testing.B) {
	benchMuxThroughput(b, 64*1024, false, vcrypto.CipherAES256GCM)
}

func BenchmarkMuxThroughput64K_AES256_Jitter(b *testing.B) {
	benchMuxThroughput(b, 64*1024, true, vcrypto.CipherAES256GCM)
}

func BenchmarkMuxThroughput64K_AES128(b *testing.B) {
	benchMuxThroughput(b, 64*1024, false, vcrypto.CipherAES128GCM)
}

func BenchmarkPoolPickSession(b *testing.B) {
	p := &Pool{
		cfg: PoolConfig{
			PoolConnections:      4,
			MaxStreamsPerSession: 64,
		},
	}
	for i := 0; i < 4; i++ {
		s := &Session{die: make(chan struct{}), seq: uint64(i + 1)}
		p.sessions = append(p.sessions, s)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.pickSession()
	}
}
