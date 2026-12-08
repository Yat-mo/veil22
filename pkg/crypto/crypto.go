package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const (
	PSKSize      = 32
	UserIDSize   = 6
	NonceSize    = 12
	AEADTagSize  = 16
	X25519Size   = 32
	MLKEM768EK   = mlkem.EncapsulationKeySize768
	MLKEM768CT   = mlkem.CiphertextSize768
	MLKEM768Seed = mlkem.SeedSize
)

// Domain separation contexts for BLAKE3 derive_key (inspired by SIP022).
const (
	CtxUserID           = "veil22-v1-uid"
	CtxClientHelloAuth  = "veil22-v1-clienthello-auth"
	CtxServerRandomMask = "veil22-v1-server-random-mask"
	CtxUserProof        = "veil22-v1-user-proof"
	CtxInitC2S          = "veil22-v1-init-c2s"
	CtxInitS2C          = "veil22-v1-init-s2c"
	CtxSessionMaster    = "veil22-v1-master"
	CtxTrafficC2S       = "veil22-v1-traffic-c2s"
	CtxTrafficS2C       = "veil22-v1-traffic-s2c"
	CtxIVC2S            = "veil22-v1-iv-c2s"
	CtxIVS2C            = "veil22-v1-iv-s2c"
	CtxRekey            = "veil22-v1-rekey"
	CtxDirectAuth       = "veil22-v1-direct-auth"
	CtxDirectInitS2C    = "veil22-v1-direct-init-s2c"
)

// CipherID selects the symmetric AEAD used for Phase 3 session records.
type CipherID uint8

const (
	CipherAES128GCM        CipherID = 1
	CipherAES256GCM        CipherID = 2
	CipherChaCha20Poly1305 CipherID = 3
)

func (c CipherID) String() string {
	switch c {
	case CipherAES128GCM:
		return "aes-128-gcm"
	case CipherAES256GCM:
		return "aes-256-gcm"
	case CipherChaCha20Poly1305:
		return "chacha20-poly1305"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(c))
	}
}

func (c CipherID) KeySize() int {
	switch c {
	case CipherAES128GCM:
		return 16
	case CipherAES256GCM, CipherChaCha20Poly1305:
		return 32
	default:
		return 0
	}
}

func ParseCipherID(name string) (CipherID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "aes-128-gcm", "2022-blake3-aes-128-gcm":
		return CipherAES128GCM, nil
	case "", "aes-256-gcm", "2022-blake3-aes-256-gcm":
		return CipherAES256GCM, nil
	case "chacha20-poly1305", "chacha20-ietf-poly1305", "2022-blake3-chacha20-poly1305":
		return CipherChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unsupported cipher %q", name)
	}
}

func NewAEAD(id CipherID, key []byte) (cipher.AEAD, error) {
	if len(key) != id.KeySize() || id.KeySize() == 0 {
		return nil, fmt.Errorf("invalid key size %d for cipher %s", len(key), id)
	}
	switch id {
	case CipherAES128GCM, CipherAES256GCM:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case CipherChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("unsupported cipher id %d", id)
	}
}

func NewAES256GCM(key []byte) (cipher.AEAD, error) {
	return NewAEAD(CipherAES256GCM, key)
}

// DeriveKey uses BLAKE3's native domain-separated key derivation mode.
func DeriveKey(context string, parts ...[]byte) []byte {
	return DeriveKeyLen(context, 32, parts...)
}

func DeriveKeyLen(context string, outLen int, parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	ikm := make([]byte, 0, total)
	for _, p := range parts {
		ikm = append(ikm, p...)
	}
	out := make([]byte, outLen)
	blake3.DeriveKey(out, context, ikm)
	Zeroize(ikm)
	return out
}

func Sum256(parts ...[]byte) [32]byte {
	h := blake3.New(32, nil)
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func UserID(uPSK []byte) [UserIDSize]byte {
	d := DeriveKeyLen(CtxUserID, UserIDSize, uPSK)
	var id [UserIDSize]byte
	copy(id[:], d)
	return id
}

// MakeNonce computes iv XOR u96le(seq) (RFC 8446 §5.3 style).
func MakeNonce(iv [NonceSize]byte, seq uint64) [NonceSize]byte {
	var seqBuf [NonceSize]byte
	binary.LittleEndian.PutUint64(seqBuf[:8], seq)
	var out [NonceSize]byte
	for i := range out {
		out[i] = iv[i] ^ seqBuf[i]
	}
	return out
}

// Rekey advances a symmetric traffic key and IV via a one-way BLAKE3 ratchet.
func Rekey(id CipherID, oldKey []byte, oldIV [NonceSize]byte, seq uint64) ([]byte, [NonceSize]byte) {
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	mat := DeriveKeyLen(CtxRekey, id.KeySize()+NonceSize, oldKey, oldIV[:], seqBuf[:])
	newKey := make([]byte, id.KeySize())
	copy(newKey, mat[:id.KeySize()])
	var newIV [NonceSize]byte
	copy(newIV[:], mat[id.KeySize():])
	Zeroize(mat)
	return newKey, newIV
}

func GenerateX25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func ParseX25519Private(raw []byte) (*ecdh.PrivateKey, error) {
	if len(raw) != X25519Size {
		return nil, fmt.Errorf("x25519 private key must be %d bytes, got %d", X25519Size, len(raw))
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func ParseX25519Public(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != X25519Size {
		return nil, fmt.Errorf("x25519 public key must be %d bytes, got %d", X25519Size, len(raw))
	}
	return ecdh.X25519().NewPublicKey(raw)
}

func GenerateMLKEM768() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

func EncapsulateMLKEM768(ekBytes []byte) (sharedSecret, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

func GeneratePSK() ([PSKSize]byte, error) {
	var psk [PSKSize]byte
	if _, err := io.ReadFull(rand.Reader, psk[:]); err != nil {
		return psk, err
	}
	return psk, nil
}

func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func EncodeKey(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func DecodeKey(s string, expectedLen int) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty key")
	}
	var (
		b   []byte
		err error
	)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		b, err = enc.DecodeString(s)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("decode base64 key: %w", err)
	}
	if expectedLen > 0 && len(b) != expectedLen {
		return nil, fmt.Errorf("key length must be %d bytes, got %d", expectedLen, len(b))
	}
	return b, nil
}

func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

func Zeroize(b []byte) {
	clear(b)
}

// SessionKeys holds bidirectional forward-secret traffic keys and IVs.
type SessionKeys struct {
	CipherID CipherID
	KeyC2S   []byte
	KeyS2C   []byte
	IVC2S    [NonceSize]byte
	IVS2C    [NonceSize]byte
}

// DeriveSessionKeys computes the final hybrid (X25519 + optional ML-KEM-768 + static ECDH + uPSK) keys.
func DeriveSessionKeys(id CipherID, ephSS, pqSS, staticECDH, uPSK, serverRandom, chHash []byte) (*SessionKeys, error) {
	if id.KeySize() == 0 {
		return nil, fmt.Errorf("unsupported cipher id %d", id)
	}
	master := DeriveKey(CtxSessionMaster, ephSS, pqSS, staticECDH, uPSK, serverRandom, chHash)
	defer Zeroize(master)

	keyC2S := DeriveKeyLen(CtxTrafficC2S, id.KeySize(), master)
	keyS2C := DeriveKeyLen(CtxTrafficS2C, id.KeySize(), master)
	ivC2SSlice := DeriveKeyLen(CtxIVC2S, NonceSize, master)
	ivS2CSlice := DeriveKeyLen(CtxIVS2C, NonceSize, master)

	var ivC2S, ivS2C [NonceSize]byte
	copy(ivC2S[:], ivC2SSlice)
	copy(ivS2C[:], ivS2CSlice)
	Zeroize(ivC2SSlice)
	Zeroize(ivS2CSlice)

	return &SessionKeys{
		CipherID: id,
		KeyC2S:   keyC2S,
		KeyS2C:   keyS2C,
		IVC2S:    ivC2S,
		IVS2C:    ivS2C,
	}, nil
}

func (sk *SessionKeys) Zeroize() {
	if sk == nil {
		return
	}
	Zeroize(sk.KeyC2S)
	Zeroize(sk.KeyS2C)
	Zeroize(sk.IVC2S[:])
	Zeroize(sk.IVS2C[:])
}
