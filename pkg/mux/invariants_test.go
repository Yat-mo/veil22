package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"veil22/pkg/addr"
	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/transport"
)

func testSessionPair(t *testing.T, initWin int, onStream func(*Stream)) (*Session, *Session, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	c2 := <-ch
	ln.Close()

	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	rc1, _ := transport.NewRecordConn(c1, transport.FramingDirect, keys, true)
	rc2, _ := transport.NewRecordConn(c2, transport.FramingDirect, keys, false)
	off, _ := padding.Preset("off")

	srv := NewSession(rc2, SessionOptions{
		IsClient:      false,
		PaddingScheme: off,
		InitialWindow: initWin,
		OnStream:      onStream,
	})
	cli := NewSession(rc1, SessionOptions{
		IsClient:      true,
		PaddingScheme: off,
		InitialWindow: initWin,
	})
	return cli, srv, func() {
		cli.Close()
		srv.Close()
	}
}

// Counterexample: InitialWindow = 16384 (< 64 KiB) previously clamped lowWater UP to 65536,
// so CmdWindow was NEVER sent -> permanent deadlock after sending 16384 bytes.
func TestSmallInitialWindowDoesNotDeadlock(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 40*1024)
	gotCh := make(chan int, 1)
	cli, _, cleanup := testSessionPair(t, 16*1024, func(st *Stream) {
		defer st.Close()
		_ = st.SendSYNACK(nil)
		b, _ := io.ReadAll(st)
		gotCh <- len(b)
	})
	defer cleanup()

	st, err := cli.OpenStream(context.Background(), ProtoTCP, addr.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetWriteDeadline(time.Now().Add(800 * time.Millisecond))
	n, err := st.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("DEADLOCK with 16KiB window: wrote %d/%d err=%v", n, len(payload), err)
	}
	_ = st.CloseWrite()
	select {
	case got := <-gotCh:
		if got != len(payload) {
			t.Fatalf("received %d != %d", got, len(payload))
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reader")
	}
}

func TestCmdWindowOverflowSaturates(t *testing.T) {
	st := newStream(nil, 1, ProtoTCP, addr.Addr{}, math.MaxInt-100)
	st.addSendWindow(500)
	if st.sendWindow <= 0 {
		t.Fatalf("sendWindow wrapped negative: %d", st.sendWindow)
	}
}

// Counterexample: peer ignoring credit window must not blow up server RAM unboundedly.
func TestInboundReceiveBufferBounded(t *testing.T) {
	const initWin = 64 * 1024
	ready := make(chan *Stream, 1)
	cli, _, cleanup := testSessionPair(t, initWin, func(st *Stream) {
		_ = st.SendSYNACK(nil)
		ready <- st
		<-st.session.Done()
	})
	defer cleanup()

	st, err := cli.OpenStream(context.Background(), ProtoTCP, addr.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 80}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srvSt := <-ready
	// Bypass client sendWindow directly to simulate a malicious peer blasting raw CmdPSH frames.
	chunk := make([]byte, 16000)
	for i := 0; i < 16; i++ { // 256 KiB = 4x InitialWindow (64 KiB)
		_ = cli.writeRawFrames(encodeFrame(CmdPSH, st.id, chunk), false)
	}
	time.Sleep(100 * time.Millisecond)
	srvSt.rmu.Lock()
	buffered := srvSt.rbuf.Len()
	srvSt.rmu.Unlock()
	if buffered > initWin*2 {
		t.Fatalf("OOM VULNERABILITY: server buffered %d bytes (> 2x InitialWindow=%d) with zero Reads", buffered, initWin)
	}
}

// Counterexample: remote dial error ("connection refused") via CmdSYNACK must NOT kill the healthy outer session.
func TestPoolKeepsHealthySessionOnRemoteDialError(t *testing.T) {
	var dials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	off, _ := padding.Preset("off")

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rc, _ := transport.NewRecordConn(c, transport.FramingDirect, keys, false)
			NewSession(rc, SessionOptions{
				IsClient:      false,
				PaddingScheme: off,
				OnStream: func(st *Stream) {
					_ = st.SendSYNACK(errors.New("connection refused"))
				},
			})
		}
	}()

	pool := NewPool(PoolConfig{
		InitialScheme:   off,
		PoolConnections: 1,
		MinIdleSessions: 0,
		Dial: func(ctx context.Context, cur *padding.Scheme) (*transport.RecordConn, *padding.Scheme, error) {
			dials.Add(1)
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				return nil, nil, err
			}
			rc, err := transport.NewRecordConn(c, transport.FramingDirect, keys, true)
			return rc, nil, err
		},
	})
	defer pool.Close()

	target := addr.Addr{IP: netip.MustParseAddr("127.0.0.1"), Port: 1}
	for i := 0; i < 3; i++ {
		_, err := pool.OpenTCP(context.Background(), target, nil)
		if err == nil {
			t.Fatal("expected dial error")
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("outer session torn down on remote SYNACK error: got %d dials for 3 refused streams, want 1", got)
	}
	_ = binary.BigEndian
}

// Counterexample: earlyData must be charged to client sendWindow so total credit never inflates above InitialWindow.
func TestEarlyDataChargedToSendWindow(t *testing.T) {
	const initWin = 128 * 1024
	cli, _, cleanup := testSessionPair(t, initWin, func(st *Stream) {
		defer st.Close()
		_ = st.SendSYNACK(nil)
		_, _ = io.Copy(io.Discard, st)
	})
	defer cleanup()

	early := make([]byte, 4096)
	st, err := cli.OpenStream(context.Background(), ProtoTCP, addr.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 80}, early)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.wmu.Lock()
	win := st.sendWindow
	st.wmu.Unlock()
	if win != initWin-len(early) {
		t.Fatalf("sendWindow after %dB earlyData = %d, want %d", len(early), win, initWin-len(early))
	}
}

// Regression test for Pool.dialSession OnClose closure data race when peer immediately closes.
func TestPoolDialSessionImmediateCloseNoRace(t *testing.T) {
	off, _ := padding.Preset("off")
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	pool := NewPool(PoolConfig{
		InitialScheme:   off,
		MinIdleSessions: 0,
		Dial: func(ctx context.Context, cur *padding.Scheme) (*transport.RecordConn, *padding.Scheme, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close() // Force immediate EOF in recvLoop concurrently with dialSession return.
			rc, err := transport.NewRecordConn(c1, transport.FramingDirect, keys, true)
			return rc, nil, err
		},
	})
	defer pool.Close()
	for i := 0; i < 30; i++ {
		_, _ = pool.dialSession(context.Background())
	}
	time.Sleep(20 * time.Millisecond)
	if n := pool.SessionCount(); n != 0 {
		t.Fatalf("leaked %d already-closed sessions in pool", n)
	}
}

// Regression test for ReadPacketRaw recursive stack/timer leak under repeated SetReadDeadline.
func TestReadPacketRawDeadlineLoopNoLeak(t *testing.T) {
	cli, _, cleanup := testSessionPair(t, DefaultStreamWindow, func(st *Stream) {
		_ = st.SendSYNACK(nil)
		<-st.session.Done()
	})
	defer cleanup()
	st, err := cli.OpenStream(context.Background(), ProtoUDP, addr.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 53}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	go func() {
		for i := 0; i < 500; i++ {
			_ = st.SetReadDeadline(time.Now().Add(time.Second))
		}
		_ = st.SetReadDeadline(time.Now().Add(-time.Millisecond))
	}()
	if _, err := st.ReadPacketRaw(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

// Regression test for commit f51adaa boundary invariant:
// On the final shaped packet (pkt+1 >= sc.Stop), sendPadding MUST flip false immediately
// so the very next stream's inner-TLS ClientHello shaping is not skipped at the boundary.
func TestPaddingStopBoundaryInnerTLSShaping(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	c2 := <-ch
	ln.Close()

	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	rc1, _ := transport.NewRecordConn(c1, transport.FramingDirect, keys, true)
	rc2, _ := transport.NewRecordConn(c2, transport.FramingDirect, keys, false)

	// Stop=3 -> pkt=1 and pkt=2 are shaped; immediately after pkt=2, sendPadding MUST be false.
	sc, err := padding.Parse("stop=3\n1=100-100\n2=100-100\n")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewSession(rc2, SessionOptions{
		IsClient:      false,
		PaddingScheme: sc,
		OnStream: func(st *Stream) {
			_ = st.SendSYNACK(nil)
			_, _ = io.Copy(io.Discard, st)
		},
	})
	cli := NewSession(rc1, SessionOptions{
		IsClient:        true,
		PaddingScheme:   sc,
		InnerTLSShaping: true,
	})
	defer func() {
		cli.Close()
		srv.Close()
	}()

	if !cli.sendPadding.Load() {
		t.Fatal("expected sendPadding=true initially for stop=3")
	}
	if err := cli.writeRawFrames(encodeFrame(CmdPad, 0, []byte("1")), true); err != nil {
		t.Fatal(err)
	}
	if !cli.sendPadding.Load() {
		t.Fatal("expected sendPadding=true after pkt=1 of stop=3")
	}
	if err := cli.writeRawFrames(encodeFrame(CmdPad, 0, []byte("2")), true); err != nil {
		t.Fatal(err)
	}
	if cli.sendPadding.Load() {
		t.Fatal("sendPadding stayed true after final shaped packet (pkt=2, stop=3); next stream inner-TLS shaping would slip")
	}
}
