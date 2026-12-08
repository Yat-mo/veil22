package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/platform"
)

const (
	directSaltLen      = 16
	directFixedPlain   = 1 + 1 + 1 + vcrypto.UserIDSize + 6 + 2 // ver + cipher + flags + uid + ts48 + varLen = 17B
	directFixedWireLen = vcrypto.X25519Size + directSaltLen + directFixedPlain + vcrypto.AEADTagSize
)

var ErrDirectAuthFailed = errors.New("direct-aead authentication failed")

// DirectServerConfig configures the non-TLS direct-aead mode intended for
// private relay / IX / CNIX hops where carrying TLS SNI is undesired.
// For direct GFW traversal, use Phantom-TLS instead.
type DirectServerConfig struct {
	PrivateKey       *ecdh.PrivateKey
	IdentityPSK      [vcrypto.PSKSize]byte
	Users            map[[vcrypto.UserIDSize]byte]UserEntry
	MaxTimeDiff      time.Duration
	HandshakeTimeout time.Duration
	PaddingScheme    *padding.Scheme
	Replay           *vcrypto.ReplayFilter
	CloseStrategy    CloseStrategy
	Now              func() time.Time

	initOnce sync.Once
}

func (c *DirectServerConfig) defaults() {
	c.initOnce.Do(func() {
		if c.MaxTimeDiff <= 0 {
			c.MaxTimeDiff = vcrypto.DefaultMaxTimeDiff
		}
		if c.HandshakeTimeout <= 0 {
			c.HandshakeTimeout = defaultHandshakeTimeout
		}
		if c.PaddingScheme == nil {
			c.PaddingScheme = padding.MustDefault()
		}
		if c.Replay == nil {
			c.Replay = vcrypto.NewReplayFilter(vcrypto.DefaultReplayWindow, vcrypto.DefaultReplayMaxEntries)
		}
		if c.Now == nil {
			c.Now = time.Now
		}
	})
}

type DirectClientConfig struct {
	ServerAddr       string
	ServerPublicKey  *ecdh.PublicKey
	IdentityPSK      [vcrypto.PSKSize]byte
	UserPSK          [vcrypto.PSKSize]byte
	CipherID         vcrypto.CipherID
	EnablePQ         bool
	PaddingScheme    *padding.Scheme
	HandshakeTimeout time.Duration
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	Now              func() time.Time
}

func (c *DirectClientConfig) defaults() {
	if c.CipherID == 0 {
		c.CipherID = vcrypto.CipherAES256GCM
	}
	if c.PaddingScheme == nil {
		c.PaddingScheme = padding.MustDefault()
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = defaultHandshakeTimeout
	}
	if c.DialContext == nil {
		var d net.Dialer
		c.DialContext = d.DialContext
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// AcceptDirect handles a direct-aead connection using SS-2022 §3.1.4 single-read
// semantics and uniform close strategy to eliminate byte-consumption RST oracles.
func AcceptDirect(conn net.Conn, cfg *DirectServerConfig) (*RecordConn, *HandshakeResult, error) {
	cfg.defaults()
	_ = conn.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))

	reject := func(err error) (*RecordConn, *HandshakeResult, error) {
		UniformClose(conn, cfg.CloseStrategy)
		return nil, nil, err
	}

	// Single read call matching SIP022 §3.1.4 anti-probe requirement.
	buf := make([]byte, MaxRecordPlaintext+256)
	n, err := conn.Read(buf)
	if err != nil || n < directFixedWireLen {
		return reject(ErrDirectAuthFailed)
	}

	cEphPubBytes := buf[:vcrypto.X25519Size]
	salt := buf[vcrypto.X25519Size : vcrypto.X25519Size+directSaltLen]
	fixedCT := buf[vcrypto.X25519Size+directSaltLen : directFixedWireLen]

	cEphPub, err := vcrypto.ParseX25519Public(cEphPubBytes)
	if err != nil {
		return reject(ErrDirectAuthFailed)
	}
	staticECDH, err := cfg.PrivateKey.ECDH(cEphPub)
	if err != nil {
		return reject(ErrDirectAuthFailed)
	}
	defer vcrypto.Zeroize(staticECDH)

	authKey := vcrypto.DeriveKey(vcrypto.CtxDirectAuth, staticECDH, cfg.IdentityPSK[:], salt)
	defer vcrypto.Zeroize(authKey)
	authAEAD, err := vcrypto.NewAES256GCM(authKey)
	if err != nil {
		return reject(ErrDirectAuthFailed)
	}

	var nonce0 [vcrypto.NonceSize]byte
	fixedPT, err := authAEAD.Open(nil, nonce0[:], fixedCT, buf[:vcrypto.X25519Size+directSaltLen])
	if err != nil || len(fixedPT) != directFixedPlain {
		return reject(ErrDirectAuthFailed)
	}

	ver := fixedPT[0]
	cipherID := vcrypto.CipherID(fixedPT[1])
	flags := fixedPT[2]
	var uid [vcrypto.UserIDSize]byte
	copy(uid[:], fixedPT[3:9])
	tsSec := int64(uint64(fixedPT[9])<<40 | uint64(fixedPT[10])<<32 | uint64(fixedPT[11])<<24 |
		uint64(fixedPT[12])<<16 | uint64(fixedPT[13])<<8 | uint64(fixedPT[14]))
	varLen := int(binary.BigEndian.Uint16(fixedPT[15:17]))

	if ver != ProtocolVersion || cipherID.KeySize() == 0 || varLen < 16+2+16+2 || varLen > MaxRecordPlaintext {
		return reject(ErrDirectAuthFailed)
	}
	now := cfg.Now()
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > cfg.MaxTimeDiff {
		return reject(ErrDirectAuthFailed)
	}
	user, exists := cfg.Users[uid]
	if !exists {
		return reject(ErrDirectAuthFailed)
	}

	replayToken := vcrypto.Sum256(cEphPubBytes, salt)
	if !cfg.Replay.CheckAndAdd(replayToken, now) {
		return reject(ErrDirectAuthFailed)
	}

	totalNeed := directFixedWireLen + varLen + vcrypto.AEADTagSize
	if totalNeed > len(buf) {
		return reject(ErrDirectAuthFailed)
	}
	// If the variable header spilled across TCP MSS (e.g. ML-KEM-768 1184B), read the rest.
	if n < totalNeed {
		if _, err := io.ReadFull(conn, buf[n:totalNeed]); err != nil {
			return reject(ErrDirectAuthFailed)
		}
		n = totalNeed
	}

	var nonce1 [vcrypto.NonceSize]byte
	nonce1[0] = 1
	varCT := buf[directFixedWireLen:totalNeed]
	varPT, err := authAEAD.Open(nil, nonce1[:], varCT, fixedCT)
	if err != nil {
		return reject(ErrDirectAuthFailed)
	}

	p := 0
	userProof := varPT[p : p+16]
	p += 16
	expectedProof := vcrypto.DeriveKeyLen(vcrypto.CtxUserProof, 16, user.PSK[:], authKey, salt)
	ok := vcrypto.ConstantTimeEqual(userProof, expectedProof)
	vcrypto.Zeroize(expectedProof)
	if !ok {
		return reject(ErrDirectAuthFailed)
	}
	ekLen := int(binary.BigEndian.Uint16(varPT[p : p+2]))
	p += 2
	if p+ekLen+16+2 > len(varPT) {
		return reject(ErrDirectAuthFailed)
	}
	mlkemEK := varPT[p : p+ekLen]
	p += ekLen
	var padDigest [16]byte
	copy(padDigest[:], varPT[p:p+16])
	p += 16
	padLen := int(binary.BigEndian.Uint16(varPT[p : p+2]))
	p += 2
	if p+padLen != len(varPT) {
		return reject(ErrDirectAuthFailed)
	}

	sEphPriv, err := vcrypto.GenerateX25519()
	if err != nil {
		return reject(err)
	}
	ephSS, err := sEphPriv.ECDH(cEphPub)
	if err != nil {
		return reject(err)
	}
	defer vcrypto.Zeroize(ephSS)

	var (
		sFlags      byte
		pqSS, pqCT  []byte
		pqEnabled   bool
		schemeBytes []byte
	)
	if flags&switchFlagPQ != 0 && len(mlkemEK) == vcrypto.MLKEM768EK {
		pqSS, pqCT, err = vcrypto.EncapsulateMLKEM768(mlkemEK)
		if err != nil {
			return reject(err)
		}
		defer vcrypto.Zeroize(pqSS)
		sFlags |= switchFlagPQ
		pqEnabled = true
	}
	if cfg.PaddingScheme != nil && padDigest != cfg.PaddingScheme.Digest {
		schemeBytes = []byte(cfg.PaddingScheme.Raw)
		sFlags |= switchFlagPaddingUpdate
	}

	sPadLen := cfg.PaddingScheme.SwitchPaddingLen()
	if sPadLen > 512 {
		sPadLen = 512
	}
	ssPlain := encodeServerSwitch(sFlags, sEphPriv.PublicKey().Bytes(), pqCT, schemeBytes, sPadLen)
	reqHash := vcrypto.Sum256(buf[:totalNeed])
	respKey := vcrypto.DeriveKey(vcrypto.CtxDirectInitS2C, authKey, reqHash[:])
	defer vcrypto.Zeroize(respKey)
	respAEAD, err := vcrypto.NewAES256GCM(respKey)
	if err != nil {
		return reject(err)
	}

	respCTLen := len(ssPlain) + vcrypto.AEADTagSize
	resp := make([]byte, 2, 2+respCTLen)
	binary.BigEndian.PutUint16(resp[:2], uint16(respCTLen))
	resp = respAEAD.Seal(resp, nonce0[:], ssPlain, resp[:2])
	vcrypto.Zeroize(ssPlain)

	if _, err := conn.Write(resp); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	keys, err := vcrypto.DeriveSessionKeys(cipherID, ephSS, pqSS, staticECDH, user.PSK[:], salt, reqHash[:])
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	defer keys.Zeroize()

	_ = conn.SetDeadline(time.Time{})
	var underlying net.Conn = conn
	if n > totalNeed {
		underlying = NewPrefixedConn(conn, buf[totalNeed:n])
	}
	rc, err := NewRecordConn(underlying, FramingDirect, keys, false)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return rc, &HandshakeResult{
		User:      user,
		CipherID:  cipherID,
		PQEnabled: pqEnabled,
	}, nil
}

// DialDirect opens a direct-aead connection (buffered into a single initial write per SIP022 §3.1.4).
func DialDirect(ctx context.Context, cfg *DirectClientConfig) (*RecordConn, *HandshakeResult, error) {
	cfg.defaults()
	conn, err := cfg.DialContext(ctx, "tcp", cfg.ServerAddr)
	if err != nil {
		return nil, nil, err
	}
	platform.TuneTCP(conn)
	_ = conn.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))

	cEphPriv, err := vcrypto.GenerateX25519()
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	staticECDH, err := cEphPriv.ECDH(cfg.ServerPublicKey)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	defer vcrypto.Zeroize(staticECDH)

	var salt [directSaltLen]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	authKey := vcrypto.DeriveKey(vcrypto.CtxDirectAuth, staticECDH, cfg.IdentityPSK[:], salt[:])
	defer vcrypto.Zeroize(authKey)
	authAEAD, err := vcrypto.NewAES256GCM(authKey)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	var (
		flags   byte
		mlkemDK *mlkem.DecapsulationKey768
		mlkemEK []byte
	)
	if cfg.EnablePQ {
		mlkemDK, err = vcrypto.GenerateMLKEM768()
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		mlkemEK = mlkemDK.EncapsulationKey().Bytes()
		flags |= switchFlagPQ
	}

	padLen := cfg.PaddingScheme.SwitchPaddingLen()
	if padLen > 512 {
		padLen = 512
	}
	userProof := vcrypto.DeriveKeyLen(vcrypto.CtxUserProof, 16, cfg.UserPSK[:], authKey, salt[:])
	defer vcrypto.Zeroize(userProof)

	varPT := make([]byte, 16+2+len(mlkemEK)+16+2+padLen)
	p := 0
	copy(varPT[p:p+16], userProof)
	p += 16
	binary.BigEndian.PutUint16(varPT[p:p+2], uint16(len(mlkemEK)))
	p += 2
	copy(varPT[p:], mlkemEK)
	p += len(mlkemEK)
	copy(varPT[p:p+16], cfg.PaddingScheme.Digest[:])
	p += 16
	binary.BigEndian.PutUint16(varPT[p:p+2], uint16(padLen))
	p += 2
	if padLen > 0 {
		_, _ = rand.Read(varPT[p : p+padLen])
	}

	var fixedPT [directFixedPlain]byte
	fixedPT[0] = ProtocolVersion
	fixedPT[1] = byte(cfg.CipherID)
	fixedPT[2] = flags
	uid := vcrypto.UserID(cfg.UserPSK[:])
	copy(fixedPT[3:9], uid[:])
	u := uint64(cfg.Now().Unix())
	fixedPT[9] = byte(u >> 40)
	fixedPT[10] = byte(u >> 32)
	fixedPT[11] = byte(u >> 24)
	fixedPT[12] = byte(u >> 16)
	fixedPT[13] = byte(u >> 8)
	fixedPT[14] = byte(u)
	binary.BigEndian.PutUint16(fixedPT[15:17], uint16(len(varPT)))

	// Single buffered Write (SIP022 §3.1.4).
	pkt := make([]byte, 0, directFixedWireLen+len(varPT)+vcrypto.AEADTagSize)
	pkt = append(pkt, cEphPriv.PublicKey().Bytes()...)
	pkt = append(pkt, salt[:]...)
	var nonce0, nonce1 [vcrypto.NonceSize]byte
	nonce1[0] = 1
	fixedCTStart := len(pkt)
	pkt = authAEAD.Seal(pkt, nonce0[:], fixedPT[:], pkt[:fixedCTStart])
	fixedCT := pkt[fixedCTStart:]
	pkt = authAEAD.Seal(pkt, nonce1[:], varPT, fixedCT)
	vcrypto.Zeroize(varPT)

	if _, err := conn.Write(pkt); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	reqHash := vcrypto.Sum256(pkt)
	respKey := vcrypto.DeriveKey(vcrypto.CtxDirectInitS2C, authKey, reqHash[:])
	defer vcrypto.Zeroize(respKey)
	respAEAD, err := vcrypto.NewAES256GCM(respKey)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	respCTLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if respCTLen < vcrypto.AEADTagSize || respCTLen > MaxRecordPlaintext+vcrypto.AEADTagSize {
		_ = conn.Close()
		return nil, nil, ErrDirectAuthFailed
	}
	respCT := make([]byte, respCTLen)
	if _, err := io.ReadFull(conn, respCT); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	ssPlain, err := respAEAD.Open(nil, nonce0[:], respCT, lenHdr[:])
	if err != nil {
		_ = conn.Close()
		return nil, nil, ErrDirectAuthFailed
	}
	ss, err := decodeServerSwitch(ssPlain)
	vcrypto.Zeroize(ssPlain)
	if err != nil || ss.ver != ProtocolVersion {
		_ = conn.Close()
		return nil, nil, ErrBadSwitch
	}

	sEphPub, err := vcrypto.ParseX25519Public(ss.sEphPub)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	ephSS, err := cEphPriv.ECDH(sEphPub)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	defer vcrypto.Zeroize(ephSS)

	var (
		pqSS      []byte
		pqEnabled bool
	)
	if cfg.EnablePQ {
		if ss.flags&switchFlagPQ == 0 || len(ss.mlkemCT) != vcrypto.MLKEM768CT {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("%w: missing ML-KEM-768 ciphertext", ErrBadSwitch)
		}
		pqSS, err = mlkemDK.Decapsulate(ss.mlkemCT)
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		defer vcrypto.Zeroize(pqSS)
		pqEnabled = true
	}

	var updatedScheme *padding.Scheme
	if ss.flags&switchFlagPaddingUpdate != 0 && len(ss.schemeBytes) > 0 {
		if parsed, perr := padding.Parse(string(ss.schemeBytes)); perr == nil {
			updatedScheme = parsed
		}
	}

	keys, err := vcrypto.DeriveSessionKeys(cfg.CipherID, ephSS, pqSS, staticECDH, cfg.UserPSK[:], salt[:], reqHash[:])
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	defer keys.Zeroize()

	_ = conn.SetDeadline(time.Time{})
	rc, err := NewRecordConn(conn, FramingDirect, keys, true)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return rc, &HandshakeResult{
		User:          NewUserEntry("", cfg.UserPSK),
		CipherID:      cfg.CipherID,
		PQEnabled:     pqEnabled,
		UpdatedScheme: updatedScheme,
	}, nil
}
