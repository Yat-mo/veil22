package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	randv2 "math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/padding"
	"veil22/pkg/stats"
	"veil22/pkg/transport"
)

const (
	// High-BDP stream flow-control defaults: 8 MiB allows ~320 Mbps single-stream
	// even at 200ms cross-border RTT (previous 512 KiB capped at ~2.3 MiB/s).
	DefaultStreamWindow    = 8 * 1024 * 1024
	DefaultWindowLowWater  = 1 * 1024 * 1024
	DefaultMaxStreams      = 64
	DefaultSYNTimeout      = 10 * time.Second
	DefaultUDPQueueSize    = 256
	bulkJitterMinPlaintext = 11264
	bulkJitterMaxPlaintext = 16000
)

var (
	frameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, FrameHeaderLen+MaxFramePayload)
			return &b
		},
	}
	rekeyFrameBytes = [FrameHeaderLen]byte{CmdRekey}
)

type SessionOptions struct {
	IsClient         bool
	PaddingScheme    *padding.Scheme
	InnerTLSShaping  bool
	BulkRecordJitter bool
	MaxStreams       int
	InitialWindow    int
	RekeyMaxRecords  uint64
	RekeyMaxBytes    uint64
	SYNTimeout       time.Duration
	Stats            *stats.Counter
	OnStream         func(s *Stream)         // server-side callback for accepted streams
	OnPaddingUpdate  func(s *padding.Scheme) // client-side callback when server sends CmdConfig
	OnClose          func()
}

func (o *SessionOptions) defaults() {
	if o.PaddingScheme == nil {
		o.PaddingScheme = padding.MustDefault()
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = DefaultMaxStreams
	}
	if o.InitialWindow <= 0 {
		o.InitialWindow = DefaultStreamWindow
	}
	if o.SYNTimeout <= 0 {
		o.SYNTimeout = DefaultSYNTimeout
	}
}

// Session multiplexes TCP streams and UDP-over-TCP datagram sessions over a
// single RecordConn with bidirectional dynamic padding, inner-TLS handshake
// splitting, credit-based flow control, and hitless symmetric rekeying.
type Session struct {
	rc   *transport.RecordConn
	opts SessionOptions

	seq       uint64 // pool sequence number
	idleSince atomic.Int64

	scheme      atomic.Pointer[padding.Scheme]
	pktCounter  atomic.Uint32
	sendPadding atomic.Bool
	writeMu     sync.Mutex

	nextStreamID atomic.Uint32
	streamMu     sync.RWMutex
	streams      map[uint32]*Stream
	activeCount  atomic.Int32

	pingMu   sync.Mutex
	pingWait map[uint64]chan struct{}
	nextPing atomic.Uint64

	ctrlSem chan struct{}

	dieOnce sync.Once
	die     chan struct{}
}

func NewSession(rc *transport.RecordConn, opts SessionOptions) *Session {
	opts.defaults()
	s := &Session{
		rc:       rc,
		opts:     opts,
		streams:  make(map[uint32]*Stream),
		pingWait: make(map[uint64]chan struct{}),
		ctrlSem:  make(chan struct{}, 64),
		die:      make(chan struct{}),
	}
	s.scheme.Store(opts.PaddingScheme)
	s.sendPadding.Store(opts.PaddingScheme != nil && opts.PaddingScheme.Stop > 1)
	s.idleSince.Store(time.Now().UnixNano())
	go s.recvLoop()
	return s
}

func (s *Session) IsClosed() bool {
	select {
	case <-s.die:
		return true
	default:
		return false
	}
}

func (s *Session) Done() <-chan struct{} { return s.die }

func (s *Session) ActiveStreams() int { return int(s.activeCount.Load()) }

func (s *Session) IdleSince() time.Time { return time.Unix(0, s.idleSince.Load()) }

func (s *Session) SetPoolSeq(seq uint64) { s.seq = seq }

func (s *Session) PoolSeq() uint64 { return s.seq }

// sendAsyncFrame sends a control reply off recvLoop to prevent bidirectional TCP deadlocks.
func (s *Session) sendAsyncFrame(cmd byte, sid uint32, data []byte) {
	frame := encodeFrame(cmd, sid, data)
	select {
	case s.ctrlSem <- struct{}{}:
		go func() {
			defer func() { <-s.ctrlSem }()
			_ = s.writeRawFrames(frame, false)
		}()
	default:
	}
}

// CloseGraceful sends CmdClose + TLS 1.3 close_notify-sized record before closing TCP.
func (s *Session) CloseGraceful() error {
	if !s.IsClosed() {
		_ = s.writeRawFrames(encodeFrame(CmdClose, 0, nil), false)
	}
	return s.closeInternal(true, nil)
}

func (s *Session) Close() error {
	return s.closeInternal(false, nil)
}

func (s *Session) closeInternal(withAlert bool, _ error) error {
	var err error
	s.dieOnce.Do(func() {
		close(s.die)
		if withAlert {
			err = s.rc.CloseWithAlert()
		} else {
			err = s.rc.Close()
		}
		s.streamMu.Lock()
		for _, st := range s.streams {
			st.forceClose(ErrSessionClosed)
		}
		s.streams = make(map[uint32]*Stream)
		s.activeCount.Store(0)
		s.streamMu.Unlock()

		s.pingMu.Lock()
		for k, ch := range s.pingWait {
			close(ch)
			delete(s.pingWait, k)
		}
		s.pingMu.Unlock()

		if s.opts.OnClose != nil {
			s.opts.OnClose()
		}
	})
	return err
}

// Ping verifies tunnel liveness (catches silent NAT/firewall blackholes).
func (s *Session) Ping(ctx context.Context) (time.Duration, error) {
	if s.IsClosed() {
		return 0, ErrSessionClosed
	}
	tok := s.nextPing.Add(1)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], tok)
	ch := make(chan struct{})
	s.pingMu.Lock()
	if s.IsClosed() {
		s.pingMu.Unlock()
		return 0, ErrSessionClosed
	}
	s.pingWait[tok] = ch
	s.pingMu.Unlock()

	defer func() {
		s.pingMu.Lock()
		delete(s.pingWait, tok)
		s.pingMu.Unlock()
	}()

	start := time.Now()
	if err := s.writeRawFrames(encodeFrame(CmdPing, 0, buf[:]), false); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		if s.IsClosed() {
			return 0, ErrSessionClosed
		}
		return time.Since(start), nil
	case <-s.die:
		return 0, ErrSessionClosed
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// OpenStream dials a new proxied TCP or UDP stream over this session and waits for SYNACK.
func (s *Session) OpenStream(ctx context.Context, proto byte, target addr.Addr, earlyData []byte) (*Stream, error) {
	if s.IsClosed() {
		return nil, ErrSessionClosed
	}
	addrBytes, err := target.Marshal()
	if err != nil {
		return nil, err
	}
	maxEarly := MaxFramePayload - 1 - len(addrBytes)
	if maxEarly > s.opts.InitialWindow {
		maxEarly = s.opts.InitialWindow
	}
	if len(earlyData) > maxEarly {
		earlyData = earlyData[:maxEarly]
	}

	s.streamMu.Lock()
	if s.IsClosed() {
		s.streamMu.Unlock()
		return nil, ErrSessionClosed
	}
	if len(s.streams) >= s.opts.MaxStreams {
		s.streamMu.Unlock()
		return nil, ErrMaxStreams
	}
	var sid uint32
	for {
		sid = s.nextStreamID.Add(1)
		if sid == 0 {
			continue // 0 is reserved for session control frames
		}
		if _, dup := s.streams[sid]; !dup {
			break
		}
	}
	st := newStream(s, sid, proto, target, s.opts.InitialWindow)
	if proto == ProtoTCP && len(earlyData) > 0 {
		st.sendWindow -= len(earlyData)
	}
	s.streams[sid] = st
	s.activeCount.Store(int32(len(s.streams)))
	s.streamMu.Unlock()

	payload := make([]byte, 1+len(addrBytes)+len(earlyData))
	payload[0] = proto
	copy(payload[1:], addrBytes)
	copy(payload[1+len(addrBytes):], earlyData)

	if err := s.writeRawFrames(encodeFrame(CmdSYN, sid, payload), true); err != nil {
		s.removeStream(sid)
		st.forceClose(err)
		return nil, err
	}

	// Wait for CmdSYNACK bounded by ctx and SYNTimeout.
	synTimer := time.NewTimer(s.opts.SYNTimeout)
	defer synTimer.Stop()
	select {
	case synErr := <-st.synAckCh:
		if synErr != nil {
			s.removeStream(sid)
			st.forceClose(synErr)
			return nil, synErr
		}
		return st, nil
	case <-s.die:
		s.removeStream(sid)
		return nil, ErrSessionClosed
	case <-synTimer.C:
		_ = s.writeRawFrames(encodeFrame(CmdRST, sid, nil), false)
		s.removeStream(sid)
		st.forceClose(ErrSYNTimeout)
		return nil, ErrSYNTimeout
	case <-ctx.Done():
		_ = s.writeRawFrames(encodeFrame(CmdRST, sid, nil), false)
		s.removeStream(sid)
		st.forceClose(ctx.Err())
		return nil, ctx.Err()
	}
}

func (s *Session) removeStream(sid uint32) {
	s.streamMu.Lock()
	delete(s.streams, sid)
	n := len(s.streams)
	s.activeCount.Store(int32(n))
	s.streamMu.Unlock()
	if n == 0 {
		s.idleSince.Store(time.Now().UnixNano())
	}
}

func (s *Session) maybeRekeyLocked() error {
	if !s.rc.ShouldRekey(s.opts.RekeyMaxRecords, s.opts.RekeyMaxBytes) {
		return nil
	}
	return s.rc.WriteRecordAndRekey(rekeyFrameBytes[:])
}

// writeRawFrames writes one or more serialized Veil22 frames (always ending on a
// frame boundary) as one or more outer encrypted records, applying the bidirectional
// paddingScheme for initial packets.
func (s *Session) writeRawFrames(b []byte, allowPadding bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.IsClosed() {
		return ErrSessionClosed
	}

	if s.opts.Stats != nil {
		s.opts.Stats.AddTx(len(b))
	}

	// Steady-state single-record fast path (single rc.writeMu lock for rekey check + seal + write).
	if (!allowPadding || !s.sendPadding.Load()) && len(b) > 0 && len(b) <= transport.MaxRecordPlaintext {
		if err := s.rc.WriteRecordMaybeRekey(b, rekeyFrameBytes[:], s.opts.RekeyMaxRecords, s.opts.RekeyMaxBytes); err != nil {
			_ = s.closeInternal(false, err)
			return err
		}
		return nil
	}

	if err := s.maybeRekeyLocked(); err != nil {
		_ = s.closeInternal(false, err)
		return err
	}

	if allowPadding && s.sendPadding.Load() {
		pkt := s.pktCounter.Add(1) // starts at 1 (0 is ClientSwitch/ServerSwitch)
		sc := s.scheme.Load()
		if sc == nil || pkt+1 >= sc.Stop {
			// Flip immediately on the final shaped packet so the very next stream's
			// inner-TLS shaping check never slips through the transition boundary.
			s.sendPadding.Store(false)
		}
		if sc != nil && pkt < sc.Stop {
			sizes := sc.RecordSizes(pkt)
			if len(sizes) > 0 {
				for _, target := range sizes {
					if target == padding.CheckMark {
						if len(b) == 0 {
							break
						}
						continue
					}
					if target > transport.MaxRecordPlaintext {
						target = transport.MaxRecordPlaintext
					}
					if len(b) > target {
						if err := s.rc.WriteRecord(b[:target]); err != nil {
							_ = s.closeInternal(false, err)
							return err
						}
						b = b[target:]
					} else if len(b) > 0 {
						// b ends on a complete frame boundary, so appending CmdPad is safe.
						padLen := target - len(b) - FrameHeaderLen
						out := b
						if padLen >= 0 {
							out = make([]byte, len(b), target)
							copy(out, b)
							out = appendPadFrame(out, padLen)
						}
						if err := s.rc.WriteRecord(out); err != nil {
							_ = s.closeInternal(false, err)
							return err
						}
						b = nil
					} else {
						padLen := target - FrameHeaderLen
						if padLen < 0 {
							padLen = 0
						}
						if err := s.rc.WriteRecord(appendPadFrame(nil, padLen)); err != nil {
							_ = s.closeInternal(false, err)
							return err
						}
					}
				}
				if len(b) == 0 {
					return nil
				}
			}
		} else {
			s.sendPadding.Store(false)
		}
	}

	for len(b) > 0 {
		limit := transport.MaxRecordPlaintext
		if s.opts.BulkRecordJitter && len(b) > transport.MaxRecordPlaintext {
			limit = padding.RandRange(bulkJitterMinPlaintext, bulkJitterMaxPlaintext)
		}
		if len(b) < limit {
			limit = len(b)
		}
		if err := s.rc.WriteRecord(b[:limit]); err != nil {
			_ = s.closeInternal(false, err)
			return err
		}
		b = b[limit:]
	}
	return nil
}

func (s *Session) writePaddedRecord(frameBytes []byte, padLen int) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.IsClosed() {
		return ErrSessionClosed
	}
	if err := s.maybeRekeyLocked(); err != nil {
		_ = s.closeInternal(false, err)
		return err
	}
	maxPad := transport.MaxRecordPlaintext - len(frameBytes) - FrameHeaderLen
	if padLen > maxPad {
		padLen = maxPad
	}
	out := frameBytes
	if padLen >= 0 {
		out = make([]byte, len(frameBytes), len(frameBytes)+FrameHeaderLen+padLen)
		copy(out, frameBytes)
		out = appendPadFrame(out, padLen)
	}
	if err := s.rc.WriteRecord(out); err != nil {
		_ = s.closeInternal(false, err)
		return err
	}
	return nil
}

func appendPadFrame(dst []byte, padLen int) []byte {
	need := FrameHeaderLen + padLen
	dst = slices.Grow(dst, need)
	off := len(dst)
	dst = dst[:off+need]
	clear(dst[off : off+need])
	dst[off] = CmdPad
	// streamID = 0
	binary.BigEndian.PutUint16(dst[off+5:off+7], uint16(padLen))
	// Populate a small ChaCha8 CSPRNG salt inside AEAD-encrypted padding without OS syscalls.
	if padLen > 0 {
		var salt [16]byte
		binary.LittleEndian.PutUint64(salt[:8], randv2.Uint64())
		binary.LittleEndian.PutUint64(salt[8:], randv2.Uint64())
		copy(dst[off+FrameHeaderLen:off+FrameHeaderLen+min(padLen, 16)], salt[:])
	}
	return dst
}

func (s *Session) recvLoop() {
	readScratch := make([]byte, transport.MaxRecordPlaintext+64)
	var accBuf []byte
	var acc []byte
	for {
		recPlain, err := s.rc.ReadRecordInto(readScratch)
		if err != nil {
			_ = s.closeInternal(false, err)
			return
		}
		if s.opts.Stats != nil {
			s.opts.Stats.AddRx(len(recPlain))
		}

		// Zero-copy fast path: single complete frame inside one TLS record (99%+ of bulk traffic).
		if len(acc) == 0 && len(recPlain) >= FrameHeaderLen {
			cmd := recPlain[0]
			sid := binary.BigEndian.Uint32(recPlain[1:5])
			fLen := int(binary.BigEndian.Uint16(recPlain[5:7]))
			if fLen > MaxFramePayload {
				_ = s.closeInternal(true, ErrBadFrame)
				return
			}
			if FrameHeaderLen+fLen == len(recPlain) {
				needRekey, fatalErr := s.dispatchFrame(cmd, sid, recPlain[FrameHeaderLen:])
				if fatalErr != nil {
					_ = s.closeInternal(true, fatalErr)
					return
				}
				if needRekey {
					if err := s.rc.RekeyRead(); err != nil {
						_ = s.closeInternal(false, err)
						return
					}
				}
				continue
			}
		}

		acc = append(acc, recPlain...)

		for len(acc) >= FrameHeaderLen {
			cmd := acc[0]
			sid := binary.BigEndian.Uint32(acc[1:5])
			fLen := int(binary.BigEndian.Uint16(acc[5:7]))
			if fLen > MaxFramePayload {
				_ = s.closeInternal(true, ErrBadFrame)
				return
			}
			if len(acc) < FrameHeaderLen+fLen {
				break
			}
			data := acc[FrameHeaderLen : FrameHeaderLen+fLen]
			acc = acc[FrameHeaderLen+fLen:]

			needRekey, fatalErr := s.dispatchFrame(cmd, sid, data)
			if fatalErr != nil {
				_ = s.closeInternal(true, fatalErr)
				return
			}
			if needRekey {
				// CmdRekey MUST be the last frame in its record so readSeq flips cleanly.
				if len(acc) != 0 {
					_ = s.closeInternal(true, ErrBadFrame)
					return
				}
				if err := s.rc.RekeyRead(); err != nil {
					_ = s.closeInternal(false, err)
					return
				}
			}
		}
		if len(acc) == 0 {
			if cap(accBuf) > 64*1024 {
				accBuf = nil
				acc = nil
			} else {
				acc = accBuf[:0]
			}
		} else if cap(accBuf) > 0 && len(acc) < cap(accBuf)/2 && &acc[0] != &accBuf[0] {
			// Compact residual unread bytes to offset 0 so append doesn't repeatedly reallocate.
			n := copy(accBuf[:len(acc)], acc)
			acc = accBuf[:n]
		}
		if cap(acc) > cap(accBuf) {
			accBuf = acc[:cap(acc)]
		}
	}
}

func (s *Session) dispatchFrame(cmd byte, sid uint32, data []byte) (rekey bool, err error) {
	switch cmd {
	case CmdPad:
		return false, nil

	case CmdPing:
		echo := data
		if len(echo) > 64 {
			echo = echo[:64]
		}
		s.sendAsyncFrame(CmdPong, 0, echo)
		return false, nil

	case CmdPong:
		if len(data) == 8 {
			tok := binary.BigEndian.Uint64(data)
			s.pingMu.Lock()
			if ch, ok := s.pingWait[tok]; ok {
				close(ch)
				delete(s.pingWait, tok)
			}
			s.pingMu.Unlock()
		}
		return false, nil

	case CmdRekey:
		return true, nil

	case CmdConfig:
		if s.opts.IsClient && len(data) > 0 {
			if sc, perr := padding.Parse(string(data)); perr == nil {
				s.scheme.Store(sc)
				if s.opts.OnPaddingUpdate != nil {
					s.opts.OnPaddingUpdate(sc)
				}
			}
		}
		return false, nil

	case CmdClose:
		return false, io.EOF

	case CmdSYN:
		if s.opts.IsClient || sid == 0 || len(data) < 2 {
			return false, ErrBadFrame
		}
		proto := data[0]
		if proto != ProtoTCP && proto != ProtoUDP {
			s.sendAsyncFrame(CmdSYNACK, sid, []byte("unsupported protocol"))
			return false, nil
		}
		target, consumed, derr := addr.Decode(data[1:])
		if derr != nil {
			s.sendAsyncFrame(CmdSYNACK, sid, []byte("invalid address"))
			return false, nil
		}
		early := data[1+consumed:]

		s.streamMu.Lock()
		if _, dup := s.streams[sid]; dup || len(s.streams) >= s.opts.MaxStreams {
			s.streamMu.Unlock()
			s.sendAsyncFrame(CmdSYNACK, sid, []byte("stream limit or duplicate id"))
			return false, nil
		}
		st := newStream(s, sid, proto, target, s.opts.InitialWindow)
		if len(early) > 0 {
			st.pushData(early)
		}
		s.streams[sid] = st
		s.activeCount.Store(int32(len(s.streams)))
		s.streamMu.Unlock()

		if s.opts.OnStream != nil {
			go s.opts.OnStream(st)
		} else {
			_ = st.SendSYNACK(errors.New("no stream handler"))
			_ = st.Close()
		}
		return false, nil

	case CmdSYNACK:
		s.streamMu.RLock()
		st := s.streams[sid]
		s.streamMu.RUnlock()
		if st != nil {
			var synErr error
			if len(data) > 0 {
				synErr = &RemoteOpenError{Reason: string(data)}
			}
			select {
			case st.synAckCh <- synErr:
			default:
			}
		}
		return false, nil

	case CmdPSH:
		s.streamMu.RLock()
		st := s.streams[sid]
		s.streamMu.RUnlock()
		if st != nil {
			st.pushData(data)
		}
		return false, nil

	case CmdFIN:
		s.streamMu.RLock()
		st := s.streams[sid]
		s.streamMu.RUnlock()
		if st != nil {
			st.markRemoteFIN()
		}
		return false, nil

	case CmdRST:
		s.streamMu.RLock()
		st := s.streams[sid]
		s.streamMu.RUnlock()
		if st != nil {
			st.forceClose(ErrStreamReset)
			s.removeStream(sid)
		}
		return false, nil

	case CmdWindow:
		if len(data) == 4 {
			delta := binary.BigEndian.Uint32(data)
			s.streamMu.RLock()
			st := s.streams[sid]
			s.streamMu.RUnlock()
			if st != nil && delta > 0 {
				st.addSendWindowU32(delta)
			}
		}
		return false, nil

	default:
		// Ignore unknown control frames without data for forward compatibility.
		return false, nil
	}
}

// Stream represents a multiplexed bidirectional TCP stream (implementing net.Conn)
// or a multiplexed UDP-over-TCP datagram association.
type Stream struct {
	session *Session
	id      uint32
	proto   byte
	target  addr.Addr

	synAckCh   chan error
	synAckOnce sync.Once

	// TCP receive buffer + condition notifications
	rmu           sync.Mutex
	rbuf          bytes.Buffer
	remoteFIN     bool
	localClosed   bool
	closedErr     error
	readNotify    chan struct{}
	readDeadline  time.Time
	consumedBytes int
	lowWater      int
	maxRecvBuf    int

	// UDP datagram queue (when proto == ProtoUDP)
	udpCh chan []byte

	// Credit-based send flow control (TCP); sendMu serializes CmdPSH/CmdFIN order on wire.
	sendMu        sync.Mutex
	wmu           sync.Mutex
	sendWindow    int
	localFIN      bool
	writeNotify   chan struct{}
	writeDeadline time.Time
	writeCount    uint32
}

func newStream(sess *Session, id uint32, proto byte, target addr.Addr, initWin int) *Stream {
	if initWin <= 0 {
		initWin = DefaultStreamWindow
	}
	lw := initWin / 8
	if lw < 64*1024 {
		lw = 64 * 1024
	}
	if half := max(1, initWin/2); lw > half {
		lw = half
	}
	if lw > DefaultWindowLowWater {
		lw = DefaultWindowLowWater
	}
	maxBuf := initWin * 2
	if maxBuf < initWin || maxBuf < 256*1024 {
		if initWin > math.MaxInt/2 {
			maxBuf = math.MaxInt
		} else {
			maxBuf = max(initWin*2, 256*1024)
		}
	}
	// Ensure small configured windows still enforce a strict 2x credit cap.
	if initWin < 128*1024 {
		maxBuf = initWin * 2
	}
	st := &Stream{
		session:     sess,
		id:          id,
		proto:       proto,
		target:      target,
		synAckCh:    make(chan error, 1),
		readNotify:  make(chan struct{}, 1),
		writeNotify: make(chan struct{}, 1),
		sendWindow:  initWin,
		lowWater:    lw,
		maxRecvBuf:  maxBuf,
	}
	if proto == ProtoUDP {
		st.udpCh = make(chan []byte, DefaultUDPQueueSize)
	}
	return st
}

func (st *Stream) Proto() byte       { return st.proto }
func (st *Stream) Target() addr.Addr { return st.target }

func (st *Stream) LocalAddr() net.Addr  { return st.session.rc.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.session.rc.RemoteAddr() }

// SendSYNACK reports outbound dial result (nil = success) back to the client.
func (st *Stream) SendSYNACK(dialErr error) error {
	var sendErr error
	st.synAckOnce.Do(func() {
		var msg []byte
		if dialErr != nil {
			msg = []byte(dialErr.Error())
			if len(msg) > 512 {
				msg = msg[:512]
			}
		}
		sendErr = st.session.writeRawFrames(encodeFrame(CmdSYNACK, st.id, msg), true)
		if dialErr != nil {
			st.forceClose(dialErr)
			st.session.removeStream(st.id)
		}
	})
	return sendErr
}

func (st *Stream) pushData(data []byte) {
	if st.proto == ProtoUDP {
		cp := make([]byte, len(data))
		copy(cp, data)
		select {
		case st.udpCh <- cp:
		default:
			// Drop datagram if local receiver is stalled rather than HOL-blocking TCP streams.
		}
		return
	}
	st.rmu.Lock()
	if st.localClosed || st.remoteFIN {
		st.rmu.Unlock()
		return
	}
	if st.maxRecvBuf > 0 && st.rbuf.Len()+len(data) > st.maxRecvBuf {
		st.rmu.Unlock()
		st.forceClose(ErrStreamReset)
		if st.session != nil {
			st.session.removeStream(st.id)
			st.session.sendAsyncFrame(CmdRST, st.id, nil)
		}
		return
	}
	st.rbuf.Write(data)
	st.rmu.Unlock()
	signalChan(st.readNotify)
}

func (st *Stream) markRemoteFIN() {
	st.rmu.Lock()
	st.remoteFIN = true
	bothDone := st.localClosed
	st.rmu.Unlock()

	st.wmu.Lock()
	if st.localFIN {
		bothDone = true
	}
	st.wmu.Unlock()

	signalChan(st.readNotify)
	if bothDone {
		st.session.removeStream(st.id)
	}
}

func (st *Stream) forceClose(err error) {
	st.rmu.Lock()
	if st.closedErr == nil {
		st.closedErr = err
	}
	st.localClosed = true
	st.remoteFIN = true
	st.rmu.Unlock()

	st.wmu.Lock()
	st.localFIN = true
	st.wmu.Unlock()

	signalChan(st.readNotify)
	signalChan(st.writeNotify)
}

func (st *Stream) addSendWindow(delta int) {
	if delta <= 0 {
		return
	}
	st.wmu.Lock()
	if st.sendWindow > math.MaxInt-delta {
		st.sendWindow = math.MaxInt
	} else {
		st.sendWindow += delta
	}
	st.wmu.Unlock()
	signalChan(st.writeNotify)
}

func (st *Stream) addSendWindowU32(delta uint32) {
	if uint64(delta) > uint64(math.MaxInt) {
		st.addSendWindow(math.MaxInt)
		return
	}
	st.addSendWindow(int(delta))
}

func (st *Stream) Read(p []byte) (int, error) {
	if st.proto == ProtoUDP {
		pkt, err := st.ReadPacketRaw()
		if err != nil {
			return 0, err
		}
		return copy(p, pkt), nil
	}
	for {
		st.rmu.Lock()
		if st.rbuf.Len() > 0 {
			n, _ := st.rbuf.Read(p)
			if st.rbuf.Len() == 0 && st.rbuf.Cap() > 2*1024*1024 {
				// Release multi-MB peak backing array once stream drains.
				st.rbuf = bytes.Buffer{}
			}
			st.consumedBytes += n
			grant := 0
			if st.consumedBytes >= st.lowWater && !st.remoteFIN && !st.localClosed {
				grant = st.consumedBytes
				st.consumedBytes = 0
			}
			st.rmu.Unlock()
			if grant > 0 {
				var wb [4]byte
				binary.BigEndian.PutUint32(wb[:], uint32(grant))
				_ = st.session.writeRawFrames(encodeFrame(CmdWindow, st.id, wb[:]), false)
			}
			return n, nil
		}
		if st.closedErr != nil {
			err := st.closedErr
			st.rmu.Unlock()
			return 0, err
		}
		if st.remoteFIN {
			st.rmu.Unlock()
			return 0, io.EOF
		}
		if st.localClosed {
			st.rmu.Unlock()
			return 0, ErrStreamClosed
		}
		dl := st.readDeadline
		st.rmu.Unlock()

		var timer *time.Timer
		var tc <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, context.DeadlineExceeded
			}
			timer = time.NewTimer(wait)
			tc = timer.C
		}
		select {
		case <-st.readNotify:
		case <-st.session.die:
		case <-tc:
			if timer != nil {
				timer.Stop()
			}
			return 0, context.DeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (st *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if st.proto == ProtoUDP {
		if err := st.WritePacketRaw(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	st.sendMu.Lock()
	defer st.sendMu.Unlock()

	written := 0
	for len(p) > 0 {
		// Wait for credit-based flow-control window.
		st.wmu.Lock()
		for st.sendWindow <= 0 && !st.localFIN && !st.session.IsClosed() {
			dl := st.writeDeadline
			st.wmu.Unlock()
			var timer *time.Timer
			var tc <-chan time.Time
			if !dl.IsZero() {
				wait := time.Until(dl)
				if wait <= 0 {
					return written, context.DeadlineExceeded
				}
				timer = time.NewTimer(wait)
				tc = timer.C
			}
			select {
			case <-st.writeNotify:
			case <-st.session.die:
			case <-tc:
				if timer != nil {
					timer.Stop()
				}
				return written, context.DeadlineExceeded
			}
			if timer != nil {
				timer.Stop()
			}
			st.wmu.Lock()
		}
		if st.localFIN {
			st.wmu.Unlock()
			return written, ErrStreamClosed
		}
		if st.session.IsClosed() {
			st.wmu.Unlock()
			return written, ErrSessionClosed
		}

		isFirstWrite := st.writeCount == 0
		chunkMax := MaxFramePayload
		if st.session.opts.BulkRecordJitter && len(p) > bulkJitterMinPlaintext && !isFirstWrite {
			chunkMax = padding.RandRange(bulkJitterMinPlaintext, MaxFramePayload)
		}
		n := len(p)
		if n > chunkMax {
			n = chunkMax
		}
		if n > st.sendWindow {
			n = st.sendWindow
		}
		st.sendWindow -= n
		st.writeCount++
		st.wmu.Unlock()

		chunk := p[:n]

		// XTLS-Vision-inspired inner TLS handshake shaping even on reused sessions past stop!
		if isFirstWrite && st.session.opts.InnerTLSShaping && !st.session.sendPadding.Load() && padding.LooksLikeTLSHandshake(chunk) {
			parts := padding.SplitInnerTLSHandshake(len(chunk))
			off := 0
			for _, partLen := range parts {
				padLen := padding.RandRange(64, 384)
				if err := st.session.writePaddedRecord(encodeFrame(CmdPSH, st.id, chunk[off:off+partLen]), padLen); err != nil {
					return written, err
				}
				off += partLen
				written += partLen
			}
			p = p[n:]
			continue
		}

		bp := frameBufPool.Get().(*[]byte)
		fb := (*bp)[:FrameHeaderLen+len(chunk)]
		fb[0] = CmdPSH
		binary.BigEndian.PutUint32(fb[1:5], st.id)
		binary.BigEndian.PutUint16(fb[5:7], uint16(len(chunk)))
		copy(fb[FrameHeaderLen:], chunk)
		err := st.session.writeRawFrames(fb, true)
		frameBufPool.Put(bp)
		if err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// WriteDatagram sends a single addressed UDP datagram (SOCKS5_ADDR || payload) using pooled frame memory.
func (st *Stream) WriteDatagram(dst addr.Addr, payload []byte) error {
	st.wmu.Lock()
	closed := st.localFIN
	st.wmu.Unlock()
	if closed {
		return ErrStreamClosed
	}
	addrLen := dst.EncodedLen()
	if addrLen+len(payload) > MaxFramePayload {
		return fmt.Errorf("UDP datagram too large: %d", addrLen+len(payload))
	}
	bp := frameBufPool.Get().(*[]byte)
	fb := (*bp)[:FrameHeaderLen]
	fb, err := dst.AppendTo(fb)
	if err != nil {
		frameBufPool.Put(bp)
		return err
	}
	fb = append(fb, payload...)
	pLen := len(fb) - FrameHeaderLen
	if pLen > MaxFramePayload {
		frameBufPool.Put(bp)
		return fmt.Errorf("UDP datagram too large: %d", pLen)
	}
	fb[0] = CmdPSH
	binary.BigEndian.PutUint32(fb[1:5], st.id)
	binary.BigEndian.PutUint16(fb[5:7], uint16(pLen))
	err = st.session.writeRawFrames(fb, true)
	frameBufPool.Put(bp)
	return err
}

// ReadDatagram receives a single addressed UDP datagram (SOCKS5_ADDR || payload).
func (st *Stream) ReadDatagram() (addr.Addr, []byte, error) {
	raw, err := st.ReadPacketRaw()
	if err != nil {
		return addr.Addr{}, nil, err
	}
	a, n, err := addr.Decode(raw)
	if err != nil {
		return addr.Addr{}, nil, err
	}
	return a, raw[n:], nil
}

func (st *Stream) WritePacketRaw(raw []byte) error {
	if len(raw) > MaxFramePayload {
		return fmt.Errorf("packet exceeds %d bytes", MaxFramePayload)
	}
	st.wmu.Lock()
	closed := st.localFIN
	st.wmu.Unlock()
	if closed {
		return ErrStreamClosed
	}
	return st.session.writeRawFrames(encodeFrame(CmdPSH, st.id, raw), true)
}

func (st *Stream) ReadPacketRaw() ([]byte, error) {
	for {
		select {
		case pkt := <-st.udpCh:
			return pkt, nil
		default:
		}
		st.rmu.Lock()
		dl := st.readDeadline
		err := st.closedErr
		rfin := st.remoteFIN
		lcls := st.localClosed
		st.rmu.Unlock()
		if err != nil {
			return nil, err
		}
		if rfin {
			return nil, io.EOF
		}
		if lcls {
			return nil, ErrStreamClosed
		}

		var timer *time.Timer
		var tc <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return nil, context.DeadlineExceeded
			}
			timer = time.NewTimer(wait)
			tc = timer.C
		}

		select {
		case pkt := <-st.udpCh:
			if timer != nil {
				timer.Stop()
			}
			return pkt, nil
		case <-st.readNotify:
		case <-st.session.die:
			if timer != nil {
				timer.Stop()
			}
			return nil, ErrSessionClosed
		case <-tc:
			return nil, context.DeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// CloseWrite performs a graceful TCP half-close (sends CmdFIN) serialized after any active Write.
func (st *Stream) CloseWrite() error {
	st.wmu.Lock()
	if st.localFIN {
		st.wmu.Unlock()
		return nil
	}
	st.localFIN = true
	st.wmu.Unlock()
	signalChan(st.writeNotify)

	st.sendMu.Lock()
	err := st.session.writeRawFrames(encodeFrame(CmdFIN, st.id, nil), false)
	st.sendMu.Unlock()

	st.rmu.Lock()
	remoteDone := st.remoteFIN || st.localClosed
	st.rmu.Unlock()
	if remoteDone {
		st.session.removeStream(st.id)
	}
	return err
}

func (st *Stream) Close() error {
	st.rmu.Lock()
	wasClosed := st.localClosed
	st.localClosed = true
	remoteDone := st.remoteFIN
	st.rmu.Unlock()

	st.wmu.Lock()
	sendFIN := !st.localFIN
	st.localFIN = true
	st.wmu.Unlock()

	signalChan(st.readNotify)
	signalChan(st.writeNotify)

	if !wasClosed {
		if sendFIN && !st.session.IsClosed() {
			if remoteDone {
				_ = st.session.writeRawFrames(encodeFrame(CmdFIN, st.id, nil), false)
			} else {
				_ = st.session.writeRawFrames(encodeFrame(CmdRST, st.id, nil), false)
			}
		}
		st.session.removeStream(st.id)
	}
	return nil
}

func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.rmu.Lock()
	st.readDeadline = t
	st.rmu.Unlock()
	signalChan(st.readNotify)
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.wmu.Lock()
	st.writeDeadline = t
	st.wmu.Unlock()
	signalChan(st.writeNotify)
	return nil
}

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
