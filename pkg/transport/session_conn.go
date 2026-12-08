package transport

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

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

	wireBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, tlsrecord.HeaderLen+MaxRecordPlaintext+vcrypto.AEADTagSize)
			return &b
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
	writeSeq   uint64
	writeBytes uint64

	readMu    sync.Mutex
	readKey   []byte
	readIV    [vcrypto.NonceSize]byte
	readAEAD  cipher.AEAD
	readSeq   uint64
	readBytes uint64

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
	return &RecordConn{
		raw:       raw,
		framing:   framing,
		cipher:    keys.CipherID,
		writeKey:  wKey,
		writeIV:   wIV,
		writeAEAD: wAEAD,
		readKey:   rKey,
		readIV:    rIV,
		readAEAD:  rAEAD,
	}, nil
}

func (rc *RecordConn) RawConn() net.Conn { return rc.raw }

func (rc *RecordConn) Framing() FramingMode { return rc.framing }

func (rc *RecordConn) LocalAddr() net.Addr { return rc.raw.LocalAddr() }

func (rc *RecordConn) RemoteAddr() net.Addr { return rc.raw.RemoteAddr() }

// WriteRecord seals plaintext into a single outer wire record.
func (rc *RecordConn) WriteRecord(plaintext []byte) error {
	if len(plaintext) > MaxRecordPlaintext {
		return fmt.Errorf("%w: %d", ErrPlaintextTooBig, len(plaintext))
	}
	rc.writeMu.Lock()
	defer rc.writeMu.Unlock()

	if rc.closed.Load() {
		return net.ErrClosed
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

	nonce := vcrypto.MakeNonce(rc.writeIV, rc.writeSeq)
	buf = rc.writeAEAD.Seal(buf, nonce[:], plaintext, buf[:hdrLen])

	_, err := rc.raw.Write(buf)
	wireBufPool.Put(bp)
	if err != nil {
		return err
	}
	rc.writeSeq++
	rc.writeBytes += uint64(len(plaintext))
	return nil
}

// WriteRecordAndRekey atomically writes plaintext (typically containing cmdRekey)
// and immediately ratchets the outgoing traffic key & resets writeSeq to 0.
func (rc *RecordConn) WriteRecordAndRekey(plaintext []byte) error {
	if len(plaintext) > MaxRecordPlaintext {
		return fmt.Errorf("%w: %d", ErrPlaintextTooBig, len(plaintext))
	}
	rc.writeMu.Lock()
	defer rc.writeMu.Unlock()

	if rc.closed.Load() {
		return net.ErrClosed
	}

	ctLen := len(plaintext) + vcrypto.AEADTagSize
	hdrLen := 2
	if rc.framing == FramingTLS13 {
		hdrLen = tlsrecord.HeaderLen
	}
	buf := make([]byte, hdrLen, hdrLen+ctLen)
	if rc.framing == FramingTLS13 {
		buf[0] = tlsrecord.TypeApplicationData
		buf[1] = 0x03
		buf[2] = 0x03
		binary.BigEndian.PutUint16(buf[3:5], uint16(ctLen))
	} else {
		binary.BigEndian.PutUint16(buf[0:2], uint16(ctLen))
	}

	nonce := vcrypto.MakeNonce(rc.writeIV, rc.writeSeq)
	buf = rc.writeAEAD.Seal(buf, nonce[:], plaintext, buf[:hdrLen])
	if _, err := rc.raw.Write(buf); err != nil {
		return err
	}
	rc.writeSeq++
	newKey, newIV := vcrypto.Rekey(rc.cipher, rc.writeKey, rc.writeIV, rc.writeSeq)
	newAEAD, err := vcrypto.NewAEAD(rc.cipher, newKey)
	if err != nil {
		vcrypto.Zeroize(newKey)
		return err
	}
	vcrypto.Zeroize(rc.writeKey)
	rc.writeKey = newKey
	rc.writeIV = newIV
	rc.writeAEAD = newAEAD
	rc.writeSeq = 0
	rc.writeBytes = 0
	return nil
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
	defer rc.writeMu.Unlock()
	return rc.writeSeq >= maxRecords || rc.writeBytes >= maxBytes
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
	rc.readBytes = 0
	return nil
}

// ReadRecord reads and authenticates one outer wire record into a newly allocated slice.
// In TLS 1.3 mode, an authentication failure emits a standard 24-byte encrypted
// TLS 1.3 Alert record (bad_record_mac length) before closing the socket.
func (rc *RecordConn) ReadRecord() ([]byte, error) {
	return rc.ReadRecordInto(nil)
}

// ReadRecordInto reads and authenticates one outer wire record reusing scratch
// capacity when large enough (zero allocation on steady-state reads).
func (rc *RecordConn) ReadRecordInto(scratch []byte) ([]byte, error) {
	rc.readMu.Lock()
	defer rc.readMu.Unlock()

	if rc.closed.Load() {
		return nil, net.ErrClosed
	}

	var hdr []byte
	var ctLen int
	if rc.framing == FramingTLS13 {
		var h [tlsrecord.HeaderLen]byte
		if _, err := io.ReadFull(rc.raw, h[:]); err != nil {
			return nil, err
		}
		if h[0] != tlsrecord.TypeApplicationData || h[1] != 0x03 || h[2] != 0x03 {
			rc.sendFakeAlertLocked()
			return nil, fmt.Errorf("%w: %x", ErrUnexpectedType, h[:3])
		}
		ctLen = int(binary.BigEndian.Uint16(h[3:5]))
		hdr = h[:]
	} else {
		var h [2]byte
		if _, err := io.ReadFull(rc.raw, h[:]); err != nil {
			return nil, err
		}
		ctLen = int(binary.BigEndian.Uint16(h[:]))
		hdr = h[:]
	}

	if ctLen < vcrypto.AEADTagSize || ctLen > MaxRecordPlaintext+vcrypto.AEADTagSize {
		if rc.framing == FramingTLS13 {
			rc.sendFakeAlertLocked()
		}
		return nil, ErrRecordAuthFailed
	}

	var ct []byte
	if cap(scratch) >= ctLen {
		ct = scratch[:ctLen]
	} else {
		ct = make([]byte, ctLen)
	}
	if _, err := io.ReadFull(rc.raw, ct); err != nil {
		return nil, err
	}

	nonce := vcrypto.MakeNonce(rc.readIV, rc.readSeq)
	pt, err := rc.readAEAD.Open(ct[:0], nonce[:], ct, hdr)
	if err != nil {
		if rc.framing == FramingTLS13 {
			rc.sendFakeAlertLocked()
		}
		return nil, ErrRecordAuthFailed
	}
	rc.readSeq++
	rc.readBytes += uint64(len(pt))
	return pt, nil
}

func (rc *RecordConn) sendFakeAlertLocked() {
	if rc.framing != FramingTLS13 || !rc.alertSent.CompareAndSwap(false, true) {
		return
	}
	go func() {
		rc.writeMu.Lock()
		defer rc.writeMu.Unlock()
		if !rc.closed.Load() {
			_, _ = rc.raw.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
		}
	}()
}

// CloseWithAlert sends a 24-byte encrypted TLS 1.3 close_notify-sized record
// (in FramingTLS13 mode) and shuts down the connection cleanly.
func (rc *RecordConn) CloseWithAlert() error {
	if rc.framing == FramingTLS13 && rc.alertSent.CompareAndSwap(false, true) {
		rc.writeMu.Lock()
		if !rc.closed.Load() {
			_, _ = rc.raw.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
		}
		rc.writeMu.Unlock()
	}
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
	rc.writeMu.Unlock()
	rc.readMu.Lock()
	vcrypto.Zeroize(rc.readKey)
	vcrypto.Zeroize(rc.readIV[:])
	rc.readMu.Unlock()
	return err
}
