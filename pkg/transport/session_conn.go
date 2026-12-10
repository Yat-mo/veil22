package transport

import (
	"bufio"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/tlsrecord"
)

type FramingMode int

const (
	FramingTLS13  FramingMode = iota // 17 03 03 <u16 len> <ciphertext + 16B tag>
	FramingDirect                    // <u16 len> <ciphertext + 16B tag>
)

const (
	MaxRecordPlaintext = tlsrecord.MaxPlaintextLen // 16384B (RFC 8446 §5.2 compliant)
	// Default automatic symmetric key ratchet thresholds.
	DefaultRekeyMaxRecords uint64 = 1 << 20 // 1,048,576 records
	DefaultRekeyMaxBytes   uint64 = 1 << 30 // 1 GiB
)

var (
	ErrRecordAuthFailed = errors.New("record authentication failed")
	ErrPlaintextTooBig  = errors.New("record plaintext exceeds 16384 bytes")
	ErrUnexpectedType   = errors.New("unexpected TLS record type after switch")
	ErrSeqExhausted     = errors.New("record sequence counter exhausted")

	wireBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tlsrecord.HeaderLen+MaxRecordPlaintext+vcrypto.AEADTagSize)
			return &b
		},
	}

	readBufPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, 64*1024)
		},
	}
)

// RecordConn is a bidirectional, record-atomic AEAD transport supporting
// TLS 1.3 ApplicationData encapsulation, hitless per-direction rekeying,
// and realistic 24-byte encrypted TLS 1.3 Alert close semantics.
type RecordConn struct {
	raw     net.Conn
	framing FramingMode
	cipher  vcrypto.CipherID

	writeMu    sync.Mutex
	writeKey   []byte
	writeIV    [vcrypto.NonceSize]byte
	writeAEAD  cipher.AEAD
	writeNonce [vcrypto.NonceSize]byte // scratch protected by writeMu
	writeSeq   uint64
	writeBytes uint64
	writeErr   error // fail-closed after any write error to prevent AEAD nonce reuse

	readMu    sync.Mutex
	br        *bufio.Reader
	readKey   []byte
	readIV    [vcrypto.NonceSize]byte
	readAEAD  cipher.AEAD
	readNonce [vcrypto.NonceSize]byte // scratch protected by readMu
	readHdr   [tlsrecord.HeaderLen]byte
	readSeq   uint64

	closed    atomic.Bool
	alertSent atomic.Bool
}

func NewRecordConn(raw net.Conn, framing FramingMode, keys *vcrypto.SessionKeys, isClient bool) (*RecordConn, error) {
	var wKey, rKey []byte
	var wIV, rIV [vcrypto.NonceSize]byte
	if isClient {
		wKey = append([]byte(nil), keys.KeyC2S...)
		rKey = append([]byte(nil), keys.KeyS2C...)
		wIV = keys.IVC2S
		rIV = keys.IVS2C
	} else {
		wKey = append([]byte(nil), keys.KeyS2C...)
		rKey = append([]byte(nil), keys.KeyC2S...)
		wIV = keys.IVS2C
		rIV = keys.IVC2S
	}
	wAEAD, err := vcrypto.NewAEAD(keys.CipherID, wKey)
	if err != nil {
		vcrypto.Zeroize(wKey)
		vcrypto.Zeroize(rKey)
		return nil, err
	}
	rAEAD, err := vcrypto.NewAEAD(keys.CipherID, rKey)
	if err != nil {
		vcrypto.Zeroize(wKey)
		vcrypto.Zeroize(rKey)
		return nil, err
	}
	br := readBufPool.Get().(*bufio.Reader)
	br.Reset(raw)
	return &RecordConn{
		raw:       raw,
		framing:   framing,
		cipher:    keys.CipherID,
		writeKey:  wKey,
		writeIV:   wIV,
		writeAEAD: wAEAD,
		br:        br,
		readKey:   rKey,
		readIV:    rIV,
		readAEAD:  rAEAD,
	}, nil
}

func (rc *RecordConn) LocalAddr() net.Addr  { return rc.raw.LocalAddr() }
func (rc *RecordConn) RemoteAddr() net.Addr { return rc.raw.RemoteAddr() }

func (rc *RecordConn) writeRecordLocked(plaintext []byte, rekeyAfter bool) error {
	if rc.closed.Load() {
		return net.ErrClosed
	}
	if rc.writeErr != nil {
		return rc.writeErr
	}
	if rc.writeSeq == math.MaxUint64 {
		rc.writeErr = ErrSeqExhausted
		return ErrSeqExhausted
	}

	ctLen := len(plaintext) + vcrypto.AEADTagSize
	hdrLen := 2
	if rc.framing == FramingTLS13 {
		hdrLen = tlsrecord.HeaderLen
	}

	bp := wireBufPool.Get().(*[]byte)
	buf := (*bp)[:hdrLen]
	if rc.framing == FramingTLS13 {
		buf[0] = tlsrecord.TypeApplicationData
		buf[1] = 0x03
		buf[2] = 0x03
		binary.BigEndian.PutUint16(buf[3:5], uint16(ctLen))
	} else {
		binary.BigEndian.PutUint16(buf[0:2], uint16(ctLen))
	}

	rc.writeNonce = vcrypto.MakeNonce(rc.writeIV, rc.writeSeq)
	buf = rc.writeAEAD.Seal(buf, rc.writeNonce[:], plaintext, buf[:hdrLen])

	_, err := rc.raw.Write(buf)
	wireBufPool.Put(bp)
	if err != nil {
		// Fail-closed: a partial write already emitted ciphertext under writeSeq.
		rc.writeErr = err
		return err
	}
	rc.writeSeq++
	rc.writeBytes += uint64(len(plaintext))

	if rekeyAfter {
		newKey, newIV := vcrypto.Rekey(rc.cipher, rc.writeKey, rc.writeIV, rc.writeSeq)
		newAEAD, kerr := vcrypto.NewAEAD(rc.cipher, newKey)
		if kerr != nil {
			vcrypto.Zeroize(newKey)
			rc.writeErr = kerr
			return kerr
		}
		vcrypto.Zeroize(rc.writeKey)
		rc.writeKey = newKey
		rc.writeIV = newIV
		rc.writeAEAD = newAEAD
		rc.writeSeq = 0
		rc.writeBytes = 0
	}
	return nil
}

// WriteRecord seals plaintext into a single outer wire record.
func (rc *RecordConn) WriteRecord(plaintext []byte) error {
	if len(plaintext) > MaxRecordPlaintext {
		return fmt.Errorf("%w: %d", ErrPlaintextTooBig, len(plaintext))
	}
	rc.writeMu.Lock()
	err := rc.writeRecordLocked(plaintext, false)
	rc.writeMu.Unlock()
	return err
}

// WriteRecordAndRekey atomically writes plaintext (typically containing cmdRekey)
// and immediately ratchets the outgoing traffic key & resets writeSeq to 0.
func (rc *RecordConn) WriteRecordAndRekey(plaintext []byte) error {
	if len(plaintext) > MaxRecordPlaintext {
		return fmt.Errorf("%w: %d", ErrPlaintextTooBig, len(plaintext))
	}
	rc.writeMu.Lock()
	err := rc.writeRecordLocked(plaintext, true)
	rc.writeMu.Unlock()
	return err
}

// WriteRecordMaybeRekey checks rekey thresholds and writes plaintext under a single lock acquisition.
func (rc *RecordConn) WriteRecordMaybeRekey(plaintext, rekeyFrame []byte, maxRecords, maxBytes uint64) error {
	if len(plaintext) > MaxRecordPlaintext {
		return fmt.Errorf("%w: %d", ErrPlaintextTooBig, len(plaintext))
	}
	if maxRecords == 0 {
		maxRecords = DefaultRekeyMaxRecords
	}
	if maxBytes == 0 {
		maxBytes = DefaultRekeyMaxBytes
	}
	rc.writeMu.Lock()
	if rc.writeSeq >= maxRecords || rc.writeBytes >= maxBytes {
		if err := rc.writeRecordLocked(rekeyFrame, true); err != nil {
			rc.writeMu.Unlock()
			return err
		}
	}
	err := rc.writeRecordLocked(plaintext, false)
	rc.writeMu.Unlock()
	return err
}

// ShouldRekey returns true when outgoing traffic hits the key-rotation threshold.
func (rc *RecordConn) ShouldRekey(maxRecords, maxBytes uint64) bool {
	if maxRecords == 0 {
		maxRecords = DefaultRekeyMaxRecords
	}
	if maxBytes == 0 {
		maxBytes = DefaultRekeyMaxBytes
	}
	rc.writeMu.Lock()
	yes := rc.writeSeq >= maxRecords || rc.writeBytes >= maxBytes
	rc.writeMu.Unlock()
	return yes
}

// RekeyRead advances the inbound traffic key immediately after consuming a cmdRekey frame.
func (rc *RecordConn) RekeyRead() error {
	rc.readMu.Lock()
	defer rc.readMu.Unlock()
	if rc.closed.Load() {
		return net.ErrClosed
	}
	newKey, newIV := vcrypto.Rekey(rc.cipher, rc.readKey, rc.readIV, rc.readSeq)
	newAEAD, err := vcrypto.NewAEAD(rc.cipher, newKey)
	if err != nil {
		vcrypto.Zeroize(newKey)
		return err
	}
	vcrypto.Zeroize(rc.readKey)
	rc.readKey = newKey
	rc.readIV = newIV
	rc.readAEAD = newAEAD
	rc.readSeq = 0
	return nil
}

// ReadRecord reads and authenticates one outer wire record into a newly allocated slice.
func (rc *RecordConn) ReadRecord() ([]byte, error) {
	return rc.ReadRecordInto(nil)
}

// ReadRecordInto reads and authenticates one outer wire record reusing scratch
// capacity when large enough (zero allocation on steady-state reads, buffered I/O).
func (rc *RecordConn) ReadRecordInto(scratch []byte) ([]byte, error) {
	rc.readMu.Lock()
	if rc.closed.Load() || rc.br == nil {
		rc.readMu.Unlock()
		return nil, net.ErrClosed
	}
	if rc.readSeq == math.MaxUint64 {
		rc.readMu.Unlock()
		return nil, ErrSeqExhausted
	}

	hdr := rc.readHdr[:2]
	if rc.framing == FramingTLS13 {
		hdr = rc.readHdr[:]
	}
	if _, err := io.ReadFull(rc.br, hdr); err != nil {
		rc.readMu.Unlock()
		return nil, err
	}
	if rc.framing == FramingTLS13 && (hdr[0] != tlsrecord.TypeApplicationData || hdr[1] != 0x03 || hdr[2] != 0x03) {
		err := fmt.Errorf("%w: %x", ErrUnexpectedType, hdr[:3])
		rc.readMu.Unlock()
		rc.sendFakeAlert()
		return nil, err
	}
	ctLen := int(binary.BigEndian.Uint16(hdr[len(hdr)-2:]))

	if ctLen < vcrypto.AEADTagSize || ctLen > MaxRecordPlaintext+vcrypto.AEADTagSize {
		rc.readMu.Unlock()
		if rc.framing == FramingTLS13 {
			rc.sendFakeAlert()
		}
		return nil, ErrRecordAuthFailed
	}

	var ct []byte
	if cap(scratch) >= ctLen {
		ct = scratch[:ctLen]
	} else {
		ct = make([]byte, ctLen)
	}
	if _, err := io.ReadFull(rc.br, ct); err != nil {
		rc.readMu.Unlock()
		return nil, err
	}

	rc.readNonce = vcrypto.MakeNonce(rc.readIV, rc.readSeq)
	pt, err := rc.readAEAD.Open(ct[:0], rc.readNonce[:], ct, hdr)
	if err != nil {
		rc.readMu.Unlock()
		if rc.framing == FramingTLS13 {
			rc.sendFakeAlert()
		}
		return nil, ErrRecordAuthFailed
	}
	rc.readSeq++
	rc.readMu.Unlock()
	return pt, nil
}

// sendFakeAlert writes a 24B encrypted TLS 1.3 alert synchronously (never called while holding readMu).
func (rc *RecordConn) sendFakeAlert() {
	if rc.framing != FramingTLS13 || !rc.alertSent.CompareAndSwap(false, true) {
		return
	}
	rc.writeMu.Lock()
	if !rc.closed.Load() {
		_ = rc.raw.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
		_, _ = rc.raw.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
	}
	rc.writeMu.Unlock()
}

// CloseWithAlert sends a 24-byte encrypted TLS 1.3 close_notify-sized record
// (in FramingTLS13 mode) and shuts down the connection cleanly.
func (rc *RecordConn) CloseWithAlert() error {
	rc.sendFakeAlert()
	return rc.Close()
}

func (rc *RecordConn) Close() error {
	if !rc.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := rc.raw.Close()
	rc.writeMu.Lock()
	vcrypto.Zeroize(rc.writeKey)
	vcrypto.Zeroize(rc.writeIV[:])
	vcrypto.Zeroize(rc.writeNonce[:])
	rc.writeMu.Unlock()
	rc.readMu.Lock()
	vcrypto.Zeroize(rc.readKey)
	vcrypto.Zeroize(rc.readIV[:])
	vcrypto.Zeroize(rc.readNonce[:])
	if rc.br != nil {
		rc.br.Reset(nil)
		readBufPool.Put(rc.br)
		rc.br = nil
	}
	rc.readMu.Unlock()
	return err
}
