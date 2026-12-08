package tlsrecord

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	TypeChangeCipherSpec byte = 0x14
	TypeAlert            byte = 0x15
	TypeHandshake        byte = 0x16
	TypeApplicationData  byte = 0x17

	HandshakeClientHello byte = 0x01
	HandshakeServerHello byte = 0x02

	ExtServerName        uint16 = 0x0000
	ExtSupportedVersions uint16 = 0x002b
	ExtKeyShare          uint16 = 0x0033

	GroupX25519         uint16 = 0x001d
	GroupX25519MLKEM768 uint16 = 0x11ec
	GroupX25519Kyber768 uint16 = 0x6399
	GroupSecp256r1      uint16 = 0x0017

	VersionTLS13 uint16 = 0x0304

	CipherTLS_AES_128_GCM_SHA256       uint16 = 0x1301
	CipherTLS_AES_256_GCM_SHA384       uint16 = 0x1302
	CipherTLS_CHACHA20_POLY1305_SHA256 uint16 = 0x1303

	HeaderLen         = 5
	MaxPlaintextLen   = 16384
	MaxCiphertextLen  = 16384 + 256 // RFC 8446 §5.2
	EncryptedAlertLen = 19          // 2B Alert + 1B content type (0x15) + 16B AEAD tag
)

// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest")
var HelloRetryRequestRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// RFC 8446 §4.1.3 TLS 1.2/1.1 downgrade sentinel prefix ("DOWNGRD").
var DowngradeSentinelPrefix = []byte{0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44}

var (
	ErrNotTLS            = errors.New("not a TLS record")
	ErrRecordTooLarge    = errors.New("TLS record exceeds maximum allowed length")
	ErrMalformedHello    = errors.New("malformed TLS hello message")
	ErrUnsupportedSuite  = errors.New("unsupported TLS 1.3 cipher suite")
	ErrInvalidInnerPlain = errors.New("invalid TLS 1.3 inner plaintext")
)

type Record struct {
	Header  [HeaderLen]byte
	Payload []byte
}

func (r Record) Type() byte { return r.Header[0] }

func (r Record) Version() uint16 { return binary.BigEndian.Uint16(r.Header[1:3]) }

func (r Record) Raw() []byte {
	out := make([]byte, HeaderLen+len(r.Payload))
	copy(out[:HeaderLen], r.Header[:])
	copy(out[HeaderLen:], r.Payload)
	return out
}

func NewAppDataRecord(ciphertext []byte) Record {
	var hdr [HeaderLen]byte
	hdr[0] = TypeApplicationData
	hdr[1] = 0x03
	hdr[2] = 0x03
	binary.BigEndian.PutUint16(hdr[3:5], uint16(len(ciphertext)))
	return Record{Header: hdr, Payload: ciphertext}
}

func IsValidRecordHeader(hdr [HeaderLen]byte) bool {
	switch hdr[0] {
	case TypeChangeCipherSpec, TypeAlert, TypeHandshake, TypeApplicationData:
	default:
		return false
	}
	return hdr[1] == 0x03 && hdr[2] <= 0x04
}

func ReadRecord(r io.Reader, maxLen int) (Record, error) {
	if maxLen <= 0 || maxLen > MaxCiphertextLen {
		maxLen = MaxCiphertextLen
	}
	var rec Record
	if _, err := io.ReadFull(r, rec.Header[:]); err != nil {
		return rec, err
	}
	if !IsValidRecordHeader(rec.Header) {
		return rec, ErrNotTLS
	}
	n := int(binary.BigEndian.Uint16(rec.Header[3:5]))
	if n > maxLen {
		return rec, fmt.Errorf("%w: %d > %d", ErrRecordTooLarge, n, maxLen)
	}
	rec.Payload = make([]byte, n)
	if _, err := io.ReadFull(r, rec.Payload); err != nil {
		return rec, err
	}
	return rec, nil
}

func WriteAppData(w io.Writer, ciphertext []byte) error {
	if len(ciphertext) > MaxCiphertextLen {
		return fmt.Errorf("%w: %d", ErrRecordTooLarge, len(ciphertext))
	}
	buf := make([]byte, HeaderLen+len(ciphertext))
	buf[0] = TypeApplicationData
	buf[1] = 0x03
	buf[2] = 0x03
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(ciphertext)))
	copy(buf[HeaderLen:], ciphertext)
	_, err := w.Write(buf)
	return err
}

// BuildFakeEncryptedAlertRecord builds a 24-byte TLS 1.3 ApplicationData record
// matching the exact wire length of an encrypted TLS 1.3 close_notify or bad_record_mac Alert
// (5B header + 2B alert + 1B inner type 0x15 + 16B AEAD tag = 24B).
func BuildFakeEncryptedAlertRecord() []byte {
	buf := make([]byte, HeaderLen+EncryptedAlertLen)
	buf[0] = TypeApplicationData
	buf[1] = 0x03
	buf[2] = 0x03
	binary.BigEndian.PutUint16(buf[3:5], EncryptedAlertLen)
	_, _ = rand.Read(buf[HeaderLen:])
	return buf
}

type KeyShare struct {
	Group uint16
	Data  []byte
}

type ClientHelloInfo struct {
	Random          [32]byte
	SessionIDOffset int
	SessionID       []byte
	SNI             string
	SupportsTLS13   bool
	KeyShares       []KeyShare
	Raw             []byte
}

// ExtractAuthX25519 returns the deterministic 32-byte X25519 client public key
// used for Veil22 ClientHello authentication: prefers standalone X25519 (0x001d),
// falling back to the trailing 32 bytes of X25519MLKEM768 (0x11ec, 1184+32=1216B).
func (c *ClientHelloInfo) ExtractAuthX25519() ([]byte, uint16, bool) {
	var hybridPub []byte
	for _, ks := range c.KeyShares {
		if ks.Group == GroupX25519 && len(ks.Data) == 32 {
			return ks.Data, GroupX25519, true
		}
		if ks.Group == GroupX25519MLKEM768 && len(ks.Data) == 1184+32 && hybridPub == nil {
			hybridPub = ks.Data[1184:]
		}
	}
	if hybridPub != nil {
		return hybridPub, GroupX25519MLKEM768, true
	}
	return nil, 0, false
}

// ParseClientHello strictly parses a TLS handshake ClientHello message (without 5B record header).
func ParseClientHello(hs []byte) (*ClientHelloInfo, error) {
	if len(hs) < 42 || hs[0] != HandshakeClientHello {
		return nil, ErrMalformedHello
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+msgLen != len(hs) {
		return nil, ErrMalformedHello
	}
	info := &ClientHelloInfo{Raw: hs}
	pos := 4
	// legacy_version (2B)
	pos += 2
	// random (32B)
	copy(info.Random[:], hs[pos:pos+32])
	pos += 32
	// legacy_session_id
	if pos >= len(hs) {
		return nil, ErrMalformedHello
	}
	sidLen := int(hs[pos])
	pos++
	if sidLen > 32 || pos+sidLen > len(hs) {
		return nil, ErrMalformedHello
	}
	info.SessionIDOffset = pos
	info.SessionID = hs[pos : pos+sidLen]
	pos += sidLen
	// cipher_suites
	if pos+2 > len(hs) {
		return nil, ErrMalformedHello
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(hs) {
		return nil, ErrMalformedHello
	}
	pos += csLen
	// compression_methods
	if pos >= len(hs) {
		return nil, ErrMalformedHello
	}
	cmLen := int(hs[pos])
	pos++
	if cmLen < 1 || pos+cmLen > len(hs) {
		return nil, ErrMalformedHello
	}
	pos += cmLen
	// extensions (optional)
	if pos == len(hs) {
		return info, nil
	}
	if pos+2 > len(hs) {
		return nil, ErrMalformedHello
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(hs) {
		return nil, ErrMalformedHello
	}
	for pos < len(hs) {
		if pos+4 > len(hs) {
			return nil, ErrMalformedHello
		}
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(hs) {
			return nil, ErrMalformedHello
		}
		extData := hs[pos : pos+extLen]
		pos += extLen

		switch extType {
		case ExtServerName:
			if len(extData) >= 5 {
				listLen := int(binary.BigEndian.Uint16(extData[:2]))
				if 2+listLen <= len(extData) {
					ep := 2
					for ep+3 <= 2+listLen {
						nameType := extData[ep]
						nameLen := int(binary.BigEndian.Uint16(extData[ep+1 : ep+3]))
						ep += 3
						if ep+nameLen > 2+listLen {
							break
						}
						if nameType == 0 && info.SNI == "" {
							info.SNI = string(extData[ep : ep+nameLen])
						}
						ep += nameLen
					}
				}
			}
		case ExtSupportedVersions:
			if len(extData) >= 3 {
				vLen := int(extData[0])
				if vLen%2 == 0 && 1+vLen == len(extData) {
					for i := 1; i < len(extData); i += 2 {
						if binary.BigEndian.Uint16(extData[i:i+2]) == VersionTLS13 {
							info.SupportsTLS13 = true
						}
					}
				}
			}
		case ExtKeyShare:
			if len(extData) >= 2 {
				ksLen := int(binary.BigEndian.Uint16(extData[:2]))
				if 2+ksLen == len(extData) {
					kp := 2
					for kp+4 <= len(extData) {
						grp := binary.BigEndian.Uint16(extData[kp : kp+2])
						dLen := int(binary.BigEndian.Uint16(extData[kp+2 : kp+4]))
						kp += 4
						if kp+dLen > len(extData) {
							return nil, ErrMalformedHello
						}
						info.KeyShares = append(info.KeyShares, KeyShare{
							Group: grp,
							Data:  extData[kp : kp+dLen],
						})
						kp += dLen
					}
				}
			}
		}
	}
	return info, nil
}

type ServerHelloInfo struct {
	RandomOffset         int
	Random               [32]byte
	IsHRR                bool
	HasDowngradeSentinel bool
	SessionID            []byte
	CipherSuite          uint16
	SupportsTLS13        bool
	ServerShare          KeyShare
	HasServerShare       bool
	Raw                  []byte
}

func IsSpecialServerRandom(r [32]byte) bool {
	if r == HelloRetryRequestRandom {
		return true
	}
	return bytes.Equal(r[24:31], DowngradeSentinelPrefix)
}

// ParseServerHello strictly parses a TLS handshake ServerHello message (without 5B record header).
func ParseServerHello(hs []byte) (*ServerHelloInfo, error) {
	if len(hs) < 42 || hs[0] != HandshakeServerHello {
		return nil, ErrMalformedHello
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+msgLen != len(hs) {
		return nil, ErrMalformedHello
	}
	info := &ServerHelloInfo{Raw: hs, RandomOffset: 6}
	pos := 6
	copy(info.Random[:], hs[pos:pos+32])
	info.IsHRR = info.Random == HelloRetryRequestRandom
	info.HasDowngradeSentinel = bytes.Equal(info.Random[24:31], DowngradeSentinelPrefix)
	pos += 32

	if pos >= len(hs) {
		return nil, ErrMalformedHello
	}
	sidLen := int(hs[pos])
	pos++
	if sidLen > 32 || pos+sidLen+3 > len(hs) {
		return nil, ErrMalformedHello
	}
	info.SessionID = hs[pos : pos+sidLen]
	pos += sidLen

	info.CipherSuite = binary.BigEndian.Uint16(hs[pos : pos+2])
	pos += 2
	// compression method
	if hs[pos] != 0x00 {
		return nil, ErrMalformedHello
	}
	pos++
	if pos == len(hs) {
		return info, nil
	}
	if pos+2 > len(hs) {
		return nil, ErrMalformedHello
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(hs) {
		return nil, ErrMalformedHello
	}
	for pos < len(hs) {
		if pos+4 > len(hs) {
			return nil, ErrMalformedHello
		}
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(hs) {
			return nil, ErrMalformedHello
		}
		extData := hs[pos : pos+extLen]
		pos += extLen

		switch extType {
		case ExtSupportedVersions:
			if len(extData) == 2 && binary.BigEndian.Uint16(extData) == VersionTLS13 {
				info.SupportsTLS13 = true
			}
		case ExtKeyShare:
			if len(extData) >= 4 {
				grp := binary.BigEndian.Uint16(extData[:2])
				dLen := int(binary.BigEndian.Uint16(extData[2:4]))
				if 4+dLen == len(extData) {
					info.ServerShare = KeyShare{Group: grp, Data: extData[4:]}
					info.HasServerShare = true
				}
			}
		}
	}
	return info, nil
}

type tls13SuiteParams struct {
	hashNew func() hash.Hash
	hashLen int
	keyLen  int
	aeadNew func(key []byte) (cipher.AEAD, error)
}

func getTLS13Suite(suite uint16) (tls13SuiteParams, error) {
	aesGCM := func(key []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	switch suite {
	case CipherTLS_AES_128_GCM_SHA256:
		return tls13SuiteParams{hashNew: sha256.New, hashLen: 32, keyLen: 16, aeadNew: aesGCM}, nil
	case CipherTLS_AES_256_GCM_SHA384:
		return tls13SuiteParams{hashNew: sha512.New384, hashLen: 48, keyLen: 32, aeadNew: aesGCM}, nil
	case CipherTLS_CHACHA20_POLY1305_SHA256:
		return tls13SuiteParams{hashNew: sha256.New, hashLen: 32, keyLen: 32, aeadNew: chacha20poly1305.New}, nil
	default:
		return tls13SuiteParams{}, fmt.Errorf("%w: 0x%04x", ErrUnsupportedSuite, suite)
	}
}

// hkdfExpandLabel implements RFC 8446 §7.1 HKDF-Expand-Label.
func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1+len(context))
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[3+len(fullLabel)] = byte(len(context))
	copy(info[4+len(fullLabel):], context)
	return hkdf.Expand(h, secret, string(info), length)
}

// DeriveServerHandshakeKeys computes the RFC 8446 §7.1 server_handshake_traffic
// AEAD and IV from (ClientHello, ServerHello, sharedSecret) to verify our
// zero-overhead ServerRandom XOR proof without modifying crypto/tls.
func DeriveServerHandshakeKeys(suite uint16, sharedSecret, chHandshake, shHandshake []byte) (cipher.AEAD, [12]byte, error) {
	var zeroIV [12]byte
	sp, err := getTLS13Suite(suite)
	if err != nil {
		return nil, zeroIV, err
	}
	zeros := make([]byte, sp.hashLen)
	earlySecret, err := hkdf.Extract(sp.hashNew, zeros, zeros)
	if err != nil {
		return nil, zeroIV, err
	}
	emptyHash := sp.hashNew().Sum(nil)
	derived, err := hkdfExpandLabel(sp.hashNew, earlySecret, "derived", emptyHash, sp.hashLen)
	if err != nil {
		return nil, zeroIV, err
	}
	hsSecret, err := hkdf.Extract(sp.hashNew, sharedSecret, derived)
	if err != nil {
		return nil, zeroIV, err
	}
	th := sp.hashNew()
	_, _ = th.Write(chHandshake)
	_, _ = th.Write(shHandshake)
	sHsTraffic, err := hkdfExpandLabel(sp.hashNew, hsSecret, "s hs traffic", th.Sum(nil), sp.hashLen)
	if err != nil {
		return nil, zeroIV, err
	}
	return DeriveTrafficKeysFromSecret(suite, sHsTraffic)
}

// DeriveTrafficKeysFromSecret computes TLS 1.3 (key, iv) from a traffic secret
// (e.g., SERVER_TRAFFIC_SECRET_0 captured from an in-memory KeyLogWriter).
func DeriveTrafficKeysFromSecret(suite uint16, secret []byte) (cipher.AEAD, [12]byte, error) {
	var iv [12]byte
	sp, err := getTLS13Suite(suite)
	if err != nil {
		return nil, iv, err
	}
	key, err := hkdfExpandLabel(sp.hashNew, secret, "key", nil, sp.keyLen)
	if err != nil {
		return nil, iv, err
	}
	ivSlice, err := hkdfExpandLabel(sp.hashNew, secret, "iv", nil, 12)
	if err != nil {
		return nil, iv, err
	}
	copy(iv[:], ivSlice)
	aead, err := sp.aeadNew(key)
	if err != nil {
		return nil, iv, err
	}
	return aead, iv, nil
}

// DecryptTLS13InnerPlaintext decrypts an RFC 8446 §5.2–5.4 ApplicationData record
// using big-endian sequence number XORed into the right end of the 12-byte IV.
func DecryptTLS13InnerPlaintext(aead cipher.AEAD, iv [12]byte, seq uint64, rec Record) ([]byte, byte, error) {
	if rec.Type() != TypeApplicationData {
		return nil, 0, ErrNotTLS
	}
	var nonce [12]byte
	copy(nonce[:], iv[:])
	var seqBE [8]byte
	binary.BigEndian.PutUint64(seqBE[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seqBE[i]
	}
	pt, err := aead.Open(nil, nonce[:], rec.Payload, rec.Header[:])
	if err != nil {
		return nil, 0, err
	}
	// Strip trailing zero padding per RFC 8446 §5.4.
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, ErrInvalidInnerPlain
	}
	return pt[:i], pt[i], nil
}
