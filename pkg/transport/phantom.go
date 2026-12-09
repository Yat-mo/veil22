package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/platform"
	"veil22/pkg/tlsrecord"
)

const (
	ProtocolVersion byte = 0x01

	switchFlagPQ            byte = 1 << 0
	switchFlagPaddingUpdate byte = 1 << 1

	maxNonSwitchAppRecords = 4
	maxRelayedNSTRecords   = 8

	defaultHandshakeTimeout = 10 * time.Second
	defaultNSTGrace         = 120 * time.Millisecond
	defaultNSTAfterFirst    = 25 * time.Millisecond
	defaultNSTMaxGrace      = 250 * time.Millisecond
)

var (
	// ErrFallbackHandled signals the caller that the connection was not a valid
	// Veil22 client and has already been transparently spliced to the decoy site.
	ErrFallbackHandled = errors.New("connection spliced to decoy")
	// ErrDecoyFallbackDetected signals the client that the handshake reached the
	// genuine decoy server (e.g. MITM hijack, clock skew, or replayed packet);
	// a benign cover HTTP request was already completed cleanly.
	ErrDecoyFallbackDetected  = errors.New("decoy fallback / MITM hijack detected; sent benign cover request")
	ErrBadSwitch              = errors.New("invalid switch message")
	ErrUnsupportedClientHello = errors.New("uTLS preset did not produce a compatible X25519 TLS 1.3 ClientHello")
)

type UserEntry struct {
	Name string
	PSK  [vcrypto.PSKSize]byte
	ID   [vcrypto.UserIDSize]byte
}

func NewUserEntry(name string, psk [vcrypto.PSKSize]byte) UserEntry {
	return UserEntry{
		Name: name,
		PSK:  psk,
		ID:   vcrypto.UserID(psk[:]),
	}
}

type HandshakeResult struct {
	User          UserEntry
	CipherID      vcrypto.CipherID
	PQEnabled     bool
	NSTRelayed    int
	UpdatedScheme *padding.Scheme // client-side: non-nil if server pushed a new padding scheme
	SNI           string
}

type PhantomServerConfig struct {
	PrivateKey       *ecdh.PrivateKey
	IdentityPSK      [vcrypto.PSKSize]byte
	Users            map[[vcrypto.UserIDSize]byte]UserEntry
	ServerNames      map[string]bool
	DecoyAddr        string
	SNIDecoys        map[string]string
	MaxTimeDiff      time.Duration
	NSTGrace         time.Duration
	NSTAfterFirst    time.Duration
	NSTMaxGrace      time.Duration
	HandshakeTimeout time.Duration
	PaddingScheme    *padding.Scheme
	Replay           *vcrypto.ReplayFilter
	DialDecoy        func(ctx context.Context, network, addr string) (net.Conn, error)
	Now              func() time.Time

	initOnce sync.Once
}

func (c *PhantomServerConfig) defaults() {
	c.initOnce.Do(func() {
		if c.MaxTimeDiff <= 0 {
			c.MaxTimeDiff = vcrypto.DefaultMaxTimeDiff
		}
		if c.NSTGrace == 0 {
			c.NSTGrace = defaultNSTGrace
		}
		if c.NSTAfterFirst == 0 {
			c.NSTAfterFirst = defaultNSTAfterFirst
		}
		if c.NSTMaxGrace == 0 {
			c.NSTMaxGrace = defaultNSTMaxGrace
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
		if c.DialDecoy == nil {
			var d net.Dialer
			c.DialDecoy = d.DialContext
		}
		if c.Now == nil {
			c.Now = time.Now
		}
	})
}

func (c *PhantomServerConfig) decoyForSNI(sni string) string {
	if sni != "" && len(c.SNIDecoys) > 0 {
		if target, ok := c.SNIDecoys[strings.ToLower(sni)]; ok && target != "" {
			return target
		}
	}
	return c.DecoyAddr
}

func (c *PhantomServerConfig) sniAllowed(sni string) bool {
	if len(c.ServerNames) == 0 {
		return true
	}
	return c.ServerNames[strings.ToLower(sni)]
}

type PhantomClientConfig struct {
	ServerAddr              string
	ServerPublicKey         *ecdh.PublicKey
	IdentityPSK             [vcrypto.PSKSize]byte
	UserPSK                 [vcrypto.PSKSize]byte
	SNI                     string
	Fingerprint             string // chrome, firefox, safari, ios, edge, randomized, golang
	CipherID                vcrypto.CipherID
	EnablePQ                bool
	PaddingScheme           *padding.Scheme
	SpiderPath              string
	RootCAs                 *x509.CertPool
	InsecureSkipDecoyVerify bool
	HandshakeTimeout        time.Duration
	DialContext             func(ctx context.Context, network, addr string) (net.Conn, error)
	Now                     func() time.Time
}

func (c *PhantomClientConfig) defaults() {
	if c.CipherID == 0 {
		c.CipherID = vcrypto.CipherAES256GCM
	}
	if c.PaddingScheme == nil {
		c.PaddingScheme = padding.MustDefault()
	}
	if c.SpiderPath == "" {
		c.SpiderPath = "/"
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

func ResolveUTLSFingerprint(name string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome":
		return utls.HelloChrome_Auto
	case "chrome120":
		return utls.HelloChrome_120
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "randomized", "random", "golang", "go":
		// Rotate exclusively across real TLS 1.3 + X25519 browser fingerprints
		// rather than synthetic HelloRandomizedALPN (which can emit TLS 1.2 or anomalous JA3/JA4).
		pool := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloChrome_120,
			utls.HelloFirefox_Auto,
			utls.HelloSafari_Auto,
			utls.HelloIOS_Auto,
		}
		return pool[padding.RandRange(0, len(pool)-1)]
	default:
		return utls.HelloChrome_Auto
	}
}

func putUint48BE(dst []byte, v int64) {
	u := uint64(v)
	dst[0] = byte(u >> 40)
	dst[1] = byte(u >> 32)
	dst[2] = byte(u >> 24)
	dst[3] = byte(u >> 16)
	dst[4] = byte(u >> 8)
	dst[5] = byte(u)
}

func getUint48BE(src []byte) int64 {
	return int64(uint64(src[0])<<40 | uint64(src[1])<<32 | uint64(src[2])<<24 |
		uint64(src[3])<<16 | uint64(src[4])<<8 | uint64(src[5]))
}

// timestampWithinWindow compares |nowSec - tsSec| against maxDiff in whole seconds
// using unsigned arithmetic, immune to int64 nanosecond multiplication overflow.
func timestampWithinWindow(nowSec, tsSec int64, maxDiff time.Duration) bool {
	if maxDiff < 0 {
		return false
	}
	maxSec := uint64(maxDiff / time.Second)
	var diff uint64
	if nowSec >= tsSec {
		diff = uint64(nowSec - tsSec)
	} else {
		diff = uint64(tsSec - nowSec)
	}
	return diff <= maxSec
}

func buildServerSwitchResp(cEphPub *ecdh.PublicKey, wantPQ bool, mlkemEK []byte, clientPadDigest [16]byte, scheme *padding.Scheme, padCap int) (ssPlain, ephSS, pqSS []byte, pqEnabled bool, err error) {
	sEphPriv, err := vcrypto.GenerateX25519()
	if err != nil {
		return nil, nil, nil, false, err
	}
	ephSS, err = sEphPriv.ECDH(cEphPub)
	if err != nil {
		return nil, nil, nil, false, err
	}
	var (
		sFlags      byte
		pqCT        []byte
		schemeBytes []byte
	)
	if wantPQ && len(mlkemEK) == vcrypto.MLKEM768EK {
		pqSS, pqCT, err = vcrypto.EncapsulateMLKEM768(mlkemEK)
		if err != nil {
			vcrypto.Zeroize(ephSS)
			return nil, nil, nil, false, err
		}
		sFlags |= switchFlagPQ
		pqEnabled = true
	}
	baseOverhead := 1 + 1 + 32 + 2 + len(pqCT) + 2 + 2
	if scheme != nil && clientPadDigest != scheme.Digest {
		cand := []byte(scheme.Raw)
		if baseOverhead+len(cand) <= MaxRecordPlaintext {
			schemeBytes = cand
			sFlags |= switchFlagPaddingUpdate
		}
	}
	padLen := scheme.SwitchPaddingLen()
	if padCap > 0 && padLen > padCap {
		padLen = padCap
	}
	if maxPad := MaxRecordPlaintext - baseOverhead - len(schemeBytes); padLen > maxPad {
		padLen = maxPad
	}
	if padLen < 0 {
		padLen = 0
	}
	ssPlain = encodeServerSwitch(sFlags, sEphPriv.PublicKey().Bytes(), pqCT, schemeBytes, padLen)
	return ssPlain, ephSS, pqSS, pqEnabled, nil
}

func finishClientSwitch(ssPlain []byte, cEphPriv *ecdh.PrivateKey, enablePQ bool, mlkemDK *mlkem.DecapsulationKey768) (ephSS, pqSS []byte, pqEnabled bool, updatedScheme *padding.Scheme, err error) {
	ss, err := decodeServerSwitch(ssPlain)
	vcrypto.Zeroize(ssPlain)
	if err != nil || ss.ver != ProtocolVersion {
		return nil, nil, false, nil, ErrBadSwitch
	}
	sEphPub, err := vcrypto.ParseX25519Public(ss.sEphPub)
	if err != nil {
		return nil, nil, false, nil, err
	}
	ephSS, err = cEphPriv.ECDH(sEphPub)
	if err != nil {
		return nil, nil, false, nil, err
	}
	if enablePQ {
		if ss.flags&switchFlagPQ == 0 || len(ss.mlkemCT) != vcrypto.MLKEM768CT {
			vcrypto.Zeroize(ephSS)
			return nil, nil, false, nil, fmt.Errorf("%w: missing ML-KEM-768 ciphertext", ErrBadSwitch)
		}
		pqSS, err = mlkemDK.Decapsulate(ss.mlkemCT)
		if err != nil {
			vcrypto.Zeroize(ephSS)
			return nil, nil, false, nil, err
		}
		pqEnabled = true
	}
	if ss.flags&switchFlagPaddingUpdate != 0 && len(ss.schemeBytes) > 0 {
		if parsed, perr := padding.Parse(string(ss.schemeBytes)); perr == nil {
			updatedScheme = parsed
		}
	}
	return ephSS, pqSS, pqEnabled, updatedScheme, nil
}

func encodeClientHelloPlaintext(uid [vcrypto.UserIDSize]byte, unixSec int64) [16]byte {
	var pt [16]byte
	pt[0] = ProtocolVersion
	pt[1] = 0x00 // reserved flags
	copy(pt[2:8], uid[:])
	// 48-bit big-endian unix timestamp (avoids year-2106 rollover).
	putUint48BE(pt[8:14], unixSec)
	_, _ = rand.Read(pt[14:16])
	return pt
}

func decodeClientHelloPlaintext(pt []byte) (ver, flags byte, uid [vcrypto.UserIDSize]byte, unixSec int64, ok bool) {
	if len(pt) != 16 {
		return 0, 0, uid, 0, false
	}
	copy(uid[:], pt[2:8])
	return pt[0], pt[1], uid, getUint48BE(pt[8:14]), true
}

func encodeClientSwitch(cipherID vcrypto.CipherID, flags byte, userProof [16]byte, cEphPub, mlkemEK []byte, padDigest [16]byte, padLen int) []byte {
	total := 1 + 1 + 1 + 16 + 32 + 2 + len(mlkemEK) + 16 + 2 + padLen
	out := make([]byte, total)
	p := 0
	out[p] = ProtocolVersion
	p++
	out[p] = byte(cipherID)
	p++
	out[p] = flags
	p++
	copy(out[p:p+16], userProof[:])
	p += 16
	copy(out[p:p+32], cEphPub)
	p += 32
	binary.BigEndian.PutUint16(out[p:p+2], uint16(len(mlkemEK)))
	p += 2
	copy(out[p:], mlkemEK)
	p += len(mlkemEK)
	copy(out[p:p+16], padDigest[:])
	p += 16
	binary.BigEndian.PutUint16(out[p:p+2], uint16(padLen))
	p += 2
	if padLen > 0 {
		_, _ = rand.Read(out[p : p+padLen])
	}
	return out
}

type parsedClientSwitch struct {
	ver       byte
	cipherID  vcrypto.CipherID
	flags     byte
	userProof [16]byte
	cEphPub   []byte
	mlkemEK   []byte
	padDigest [16]byte
}

func decodeClientSwitch(b []byte) (*parsedClientSwitch, error) {
	if len(b) < 1+1+1+16+32+2+16+2 {
		return nil, ErrBadSwitch
	}
	cs := &parsedClientSwitch{
		ver:      b[0],
		cipherID: vcrypto.CipherID(b[1]),
		flags:    b[2],
	}
	p := 3
	copy(cs.userProof[:], b[p:p+16])
	p += 16
	cs.cEphPub = append([]byte(nil), b[p:p+32]...)
	p += 32
	ekLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+ekLen+16+2 > len(b) {
		return nil, ErrBadSwitch
	}
	if ekLen > 0 {
		cs.mlkemEK = append([]byte(nil), b[p:p+ekLen]...)
		p += ekLen
	}
	copy(cs.padDigest[:], b[p:p+16])
	p += 16
	padLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+padLen != len(b) {
		return nil, ErrBadSwitch
	}
	return cs, nil
}

func encodeServerSwitch(flags byte, sEphPub, mlkemCT, schemeBytes []byte, padLen int) []byte {
	total := 1 + 1 + 32 + 2 + len(mlkemCT) + 2 + len(schemeBytes) + 2 + padLen
	out := make([]byte, total)
	p := 0
	out[p] = ProtocolVersion
	p++
	out[p] = flags
	p++
	copy(out[p:p+32], sEphPub)
	p += 32
	binary.BigEndian.PutUint16(out[p:p+2], uint16(len(mlkemCT)))
	p += 2
	copy(out[p:], mlkemCT)
	p += len(mlkemCT)
	binary.BigEndian.PutUint16(out[p:p+2], uint16(len(schemeBytes)))
	p += 2
	copy(out[p:], schemeBytes)
	p += len(schemeBytes)
	binary.BigEndian.PutUint16(out[p:p+2], uint16(padLen))
	p += 2
	if padLen > 0 {
		_, _ = rand.Read(out[p : p+padLen])
	}
	return out
}

type parsedServerSwitch struct {
	ver         byte
	flags       byte
	sEphPub     []byte
	mlkemCT     []byte
	schemeBytes []byte
}

func decodeServerSwitch(b []byte) (*parsedServerSwitch, error) {
	if len(b) < 1+1+32+2+2+2 {
		return nil, ErrBadSwitch
	}
	ss := &parsedServerSwitch{
		ver:   b[0],
		flags: b[1],
	}
	p := 2
	ss.sEphPub = append([]byte(nil), b[p:p+32]...)
	p += 32
	ctLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+ctLen+2+2 > len(b) {
		return nil, ErrBadSwitch
	}
	if ctLen > 0 {
		ss.mlkemCT = append([]byte(nil), b[p:p+ctLen]...)
		p += ctLen
	}
	scLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+scLen+2 > len(b) {
		return nil, ErrBadSwitch
	}
	if scLen > 0 {
		ss.schemeBytes = append([]byte(nil), b[p:p+scLen]...)
		p += scLen
	}
	padLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if p+padLen != len(b) {
		return nil, ErrBadSwitch
	}
	return ss, nil
}

// AcceptPhantom performs the server side of the Phantom-TLS handshake.
// Any unauthenticated, non-TLS, wrong-SNI, expired, or replayed connection is
// transparently TCP-spliced verbatim to the real decoy HTTPS site and returns
// (nil, nil, ErrFallbackHandled).
func AcceptPhantom(ctx context.Context, client net.Conn, cfg *PhantomServerConfig) (*RecordConn, *HandshakeResult, error) {
	if cfg == nil || cfg.PrivateKey == nil {
		_ = client.Close()
		return nil, nil, errors.New("missing server private key")
	}
	cfg.defaults()
	_ = client.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))

	raw, chRecordLen, looksTLS, readErr := readInitialClientHello(client)
	if len(raw) == 0 && readErr != nil {
		_ = client.Close()
		return nil, nil, readErr
	}

	fallbackTo := func(decoyAddr string, prefix []byte) (*RecordConn, *HandshakeResult, error) {
		decoy, derr := cfg.DialDecoy(ctx, "tcp", decoyAddr)
		if derr != nil {
			_ = client.Close()
			return nil, nil, fmt.Errorf("dial decoy %s: %w", decoyAddr, derr)
		}
		SpliceFallback(client, decoy, prefix)
		return nil, nil, ErrFallbackHandled
	}

	if !looksTLS || readErr != nil {
		return fallbackTo(cfg.DecoyAddr, raw)
	}

	chHandshake := raw[tlsrecord.HeaderLen : tlsrecord.HeaderLen+chRecordLen]
	chInfo, err := tlsrecord.ParseClientHello(chHandshake)
	if err != nil {
		return fallbackTo(cfg.DecoyAddr, raw)
	}

	decoyAddr := cfg.decoyForSNI(chInfo.SNI)
	if !chInfo.SupportsTLS13 || !cfg.sniAllowed(chInfo.SNI) || len(chInfo.SessionID) != 32 {
		return fallbackTo(decoyAddr, raw)
	}

	cPubBytes, _, ok := chInfo.ExtractAuthX25519()
	if !ok {
		return fallbackTo(decoyAddr, raw)
	}
	cPub, err := vcrypto.ParseX25519Public(cPubBytes)
	if err != nil {
		return fallbackTo(decoyAddr, raw)
	}
	ecdhSS, err := cfg.PrivateKey.ECDH(cPub)
	if err != nil {
		return fallbackTo(decoyAddr, raw)
	}
	defer vcrypto.Zeroize(ecdhSS)

	authKey := vcrypto.DeriveKey(vcrypto.CtxClientHelloAuth, ecdhSS, cfg.IdentityPSK[:], chInfo.Random[:20])
	defer vcrypto.Zeroize(authKey)

	authAEAD, err := vcrypto.NewAES256GCM(authKey)
	if err != nil {
		return fallbackTo(decoyAddr, raw)
	}

	chZeroed := make([]byte, len(chHandshake))
	copy(chZeroed, chHandshake)
	clear(chZeroed[chInfo.SessionIDOffset : chInfo.SessionIDOffset+32])

	pt, err := authAEAD.Open(nil, chInfo.Random[20:32], chInfo.SessionID, chZeroed)
	if err != nil {
		return fallbackTo(decoyAddr, raw)
	}

	ver, flags, uid, tsSec, ok := decodeClientHelloPlaintext(pt)
	if !ok || ver != ProtocolVersion || flags != 0 {
		return fallbackTo(decoyAddr, raw)
	}
	now := cfg.Now()
	if !timestampWithinWindow(now.Unix(), tsSec, cfg.MaxTimeDiff) {
		return fallbackTo(decoyAddr, raw)
	}
	user, exists := cfg.Users[uid]
	if !exists {
		return fallbackTo(decoyAddr, raw)
	}

	// Only insert into the exact replay table AFTER AEAD authentication passes,
	// preventing unauthenticated floods from exhausting replay memory.
	var sidToken [32]byte
	copy(sidToken[:], chInfo.SessionID)
	if !cfg.Replay.CheckAndAdd(sidToken, now) {
		return fallbackTo(decoyAddr, raw)
	}

	// Authenticated! Still forward the 100% unmodified ClientHello to the real decoy server.
	decoy, err := cfg.DialDecoy(ctx, "tcp", decoyAddr)
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("dial decoy %s: %w", decoyAddr, err)
	}
	platform.TuneTCP(decoy)
	_ = decoy.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))

	if _, err := decoy.Write(raw[:tlsrecord.HeaderLen+chRecordLen]); err != nil {
		_ = decoy.Close()
		_ = client.Close()
		return nil, nil, err
	}
	// Extra bytes trailing ClientHello (if client pipelined anything) remain for client reader.
	var clientReader io.Reader = client
	if len(raw) > tlsrecord.HeaderLen+chRecordLen {
		clientReader = io.MultiReader(bytes.NewReader(raw[tlsrecord.HeaderLen+chRecordLen:]), client)
	}

	chHash := vcrypto.Sum256(chHandshake)
	mask := vcrypto.DeriveKey(vcrypto.CtxServerRandomMask, authKey, chHash[:])
	defer vcrypto.Zeroize(mask)

	// Read decoy's first response burst containing at least the complete ServerHello record.
	firstBurst, shRecLen, shOK := readInitialServerBurst(decoy)
	if !shOK {
		if len(firstBurst) > 0 {
			_, _ = client.Write(firstBurst)
		}
		if len(raw) > tlsrecord.HeaderLen+chRecordLen {
			SpliceFallback(client, decoy, raw[tlsrecord.HeaderLen+chRecordLen:])
		} else {
			SpliceFallback(client, decoy, nil)
		}
		return nil, nil, ErrFallbackHandled
	}

	shInfo, err := tlsrecord.ParseServerHello(firstBurst[tlsrecord.HeaderLen : tlsrecord.HeaderLen+shRecLen])
	supportedGroup := err == nil && shInfo.HasServerShare &&
		(shInfo.ServerShare.Group == tlsrecord.GroupX25519 || shInfo.ServerShare.Group == tlsrecord.GroupX25519MLKEM768)
	if err != nil || !shInfo.SupportsTLS13 || shInfo.IsHRR || shInfo.HasDowngradeSentinel || !supportedGroup {
		_, _ = client.Write(firstBurst)
		if len(raw) > tlsrecord.HeaderLen+chRecordLen {
			SpliceFallback(client, decoy, raw[tlsrecord.HeaderLen+chRecordLen:])
		} else {
			SpliceFallback(client, decoy, nil)
		}
		return nil, nil, ErrFallbackHandled
	}

	origServerRandom := shInfo.Random
	var maskedRandom [32]byte
	for i := range maskedRandom {
		maskedRandom[i] = origServerRandom[i] ^ mask[i]
	}
	if tlsrecord.IsSpecialServerRandom(maskedRandom) {
		_, _ = client.Write(firstBurst)
		if len(raw) > tlsrecord.HeaderLen+chRecordLen {
			SpliceFallback(client, decoy, raw[tlsrecord.HeaderLen+chRecordLen:])
		} else {
			SpliceFallback(client, decoy, nil)
		}
		return nil, nil, ErrFallbackHandled
	}

	// Zero-overhead in-place XOR of ServerHello.Random (0 bytes added!).
	// Coalesce all complete TLS records already arrived from decoy into ONE Write()
	// to preserve exact decoy TCP segmentation & ServerFinished length (defeats Aparecium).
	copy(firstBurst[tlsrecord.HeaderLen+shInfo.RandomOffset:tlsrecord.HeaderLen+shInfo.RandomOffset+32], maskedRandom[:])
	completeEnd := completeTLSRecordsEnd(firstBurst)
	if completeEnd < tlsrecord.HeaderLen+shRecLen {
		completeEnd = tlsrecord.HeaderLen + shRecLen
	}
	if _, err := client.Write(firstBurst[:completeEnd]); err != nil {
		_ = decoy.Close()
		_ = client.Close()
		return nil, nil, err
	}

	var decoyReader io.Reader = decoy
	if completeEnd < len(firstBurst) {
		decoyReader = io.MultiReader(bytes.NewReader(firstBurst[completeEnd:]), decoy)
	}
	decoyBufReader := bufio.NewReaderSize(decoyReader, 32*1024)

	initC2SKey := vcrypto.DeriveKey(vcrypto.CtxInitC2S, authKey, origServerRandom[:], chHash[:])
	defer vcrypto.Zeroize(initC2SKey)
	initC2SAEAD, err := vcrypto.NewAES256GCM(initC2SKey)
	if err != nil {
		_ = decoy.Close()
		_ = client.Close()
		return nil, nil, err
	}

	var (
		clientWriteMu           sync.Mutex
		switched                bool
		clientFinishedForwarded atomic.Bool
		nstRelayed              atomic.Int32
		nstNotify               = make(chan struct{}, 8)
		decoyDone               = make(chan struct{})
		decoyEOF                = make(chan struct{})
	)

	// Relay remaining genuine decoy TLS handshake records (EE, Cert, CertVerify, Finished)
	// AND genuine post-handshake NewSessionTicket records verbatim on exact record boundaries.
	go func() {
		defer close(decoyDone)
		defer close(decoyEOF)
		for {
			rec, rerr := tlsrecord.ReadRecord(decoyBufReader, tlsrecord.MaxCiphertextLen)
			if rerr != nil {
				return
			}
			rawRec := rec.Raw()
			clientWriteMu.Lock()
			if switched {
				clientWriteMu.Unlock()
				return
			}
			_, werr := client.Write(rawRec)
			clientWriteMu.Unlock()
			if werr != nil {
				return
			}
			if clientFinishedForwarded.Load() && rec.Type() == tlsrecord.TypeApplicationData {
				nstRelayed.Add(1)
				select {
				case nstNotify <- struct{}{}:
				default:
				}
			}
		}
	}()

	// Read client records; forward CCS + genuine ClientFinished to decoy until we see ClientSwitch.
	clientBufReader := bufio.NewReaderSize(clientReader, 32*1024)
	var zeroNonce [vcrypto.NonceSize]byte
	nonSwitchCount := 0

	for {
		rec, rerr := tlsrecord.ReadRecord(clientBufReader, tlsrecord.MaxCiphertextLen)
		if rerr != nil {
			_ = decoy.Close()
			_ = client.Close()
			<-decoyDone
			return nil, nil, rerr
		}

		if rec.Type() == tlsrecord.TypeApplicationData && len(rec.Payload) >= vcrypto.AEADTagSize {
			if switchPlain, oerr := initC2SAEAD.Open(nil, zeroNonce[:], rec.Payload, rec.Header[:]); oerr == nil {
				cs, perr := decodeClientSwitch(switchPlain)
				if perr == nil && cs.ver == ProtocolVersion && cs.cipherID.KeySize() > 0 {
					expectedProof := vcrypto.DeriveKeyLen(vcrypto.CtxUserProof, 16, user.PSK[:], authKey, origServerRandom[:])
					proofOK := vcrypto.ConstantTimeEqual(expectedProof, cs.userProof[:])
					vcrypto.Zeroize(expectedProof)
					if proofOK {
						// Grace window so decoy's genuine NewSessionTicket record(s) triggered by
						// ClientFinished get relayed verbatim before ServerSwitch (defeats Aparecium).
						waitForDecoyNST(cfg, &nstRelayed, nstNotify, decoyEOF)

						cEphPub, kerr := vcrypto.ParseX25519Public(cs.cEphPub)
						if kerr != nil {
							vcrypto.Zeroize(switchPlain)
							_ = decoy.Close()
							_ = client.Close()
							<-decoyDone
							return nil, nil, kerr
						}
						ssPlain, ephSS, pqSS, pqEnabled, kerr := buildServerSwitchResp(
							cEphPub, cs.flags&switchFlagPQ != 0, cs.mlkemEK, cs.padDigest, cfg.PaddingScheme, 0)
						if kerr != nil {
							vcrypto.Zeroize(switchPlain)
							_ = decoy.Close()
							_ = client.Close()
							<-decoyDone
							return nil, nil, kerr
						}
						defer vcrypto.Zeroize(ephSS)
						defer vcrypto.Zeroize(pqSS)

						csHash := vcrypto.Sum256(switchPlain)
						vcrypto.Zeroize(switchPlain)
						initS2CKey := vcrypto.DeriveKey(vcrypto.CtxInitS2C, authKey, origServerRandom[:], chHash[:], csHash[:])
						defer vcrypto.Zeroize(initS2CKey)
						initS2CAEAD, kerr := vcrypto.NewAES256GCM(initS2CKey)
						if kerr != nil {
							_ = decoy.Close()
							_ = client.Close()
							<-decoyDone
							return nil, nil, kerr
						}

						ctLen := len(ssPlain) + vcrypto.AEADTagSize
						var hdr5 [tlsrecord.HeaderLen]byte
						hdr5[0] = tlsrecord.TypeApplicationData
						hdr5[1] = 0x03
						hdr5[2] = 0x03
						binary.BigEndian.PutUint16(hdr5[3:5], uint16(ctLen))
						ssCT := initS2CAEAD.Seal(nil, zeroNonce[:], ssPlain, hdr5[:])
						vcrypto.Zeroize(ssPlain)

						// Atomically cut off decoy->client on a clean TLS record boundary and emit ServerSwitch.
						clientWriteMu.Lock()
						switched = true
						_ = decoy.Close()
						werr := tlsrecord.WriteAppData(client, ssCT)
						clientWriteMu.Unlock()
						<-decoyDone
						if werr != nil {
							_ = client.Close()
							return nil, nil, werr
						}

						keys, kerr := vcrypto.DeriveSessionKeys(cs.cipherID, ephSS, pqSS, ecdhSS, user.PSK[:], origServerRandom[:], chHash[:])
						if kerr != nil {
							_ = client.Close()
							return nil, nil, kerr
						}
						defer keys.Zeroize()

						_ = client.SetDeadline(time.Time{})
						// Preserve any bytes already buffered in clientBufReader.
						var sessionUnderlying net.Conn = client
						if buffered := clientBufReader.Buffered(); buffered > 0 {
							rem := make([]byte, buffered)
							_, _ = io.ReadFull(clientBufReader, rem)
							sessionUnderlying = NewPrefixedConn(client, rem)
						}
						rc, kerr := NewRecordConn(sessionUnderlying, FramingTLS13, keys, false)
						if kerr != nil {
							_ = client.Close()
							return nil, nil, kerr
						}
						return rc, &HandshakeResult{
							User:       user,
							CipherID:   cs.cipherID,
							PQEnabled:  pqEnabled,
							NSTRelayed: int(nstRelayed.Load()),
							SNI:        chInfo.SNI,
						}, nil
					}
				}
				vcrypto.Zeroize(switchPlain)
			}

			// Not our switch record (e.g. genuine ClientFinished or cover HTTP request): forward verbatim.
			if _, werr := decoy.Write(rec.Raw()); werr != nil {
				_ = decoy.Close()
				_ = client.Close()
				<-decoyDone
				return nil, nil, werr
			}
			clientFinishedForwarded.Store(true)
			nonSwitchCount++
			if nonSwitchCount >= maxNonSwitchAppRecords {
				// Permanently transition to pure bidirectional relay so long decoy sessions spend 0 AEAD CPU.
				_ = client.SetDeadline(time.Time{})
				_ = decoy.SetDeadline(time.Time{})
				go func() {
					<-decoyDone
					if cw, ok := client.(closeWriter); ok {
						_ = cw.CloseWrite()
					}
				}()
				_, _ = io.Copy(decoy, clientBufReader)
				if cw, ok := decoy.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				<-decoyDone
				_ = decoy.Close()
				_ = client.Close()
				return nil, nil, ErrFallbackHandled
			}
			continue
		}

		// Forward CCS / Handshake / Alert verbatim to decoy.
		if _, werr := decoy.Write(rec.Raw()); werr != nil {
			_ = decoy.Close()
			_ = client.Close()
			<-decoyDone
			return nil, nil, werr
		}
	}
}

func waitForDecoyNST(cfg *PhantomServerConfig, count *atomic.Int32, notify <-chan struct{}, decoyEOF <-chan struct{}) {
	if cfg.NSTGrace <= 0 || count.Load() >= 2 {
		return
	}
	maxTimer := time.NewTimer(cfg.NSTMaxGrace)
	defer maxTimer.Stop()

	curWait := cfg.NSTGrace
	if count.Load() >= 1 {
		curWait = cfg.NSTAfterFirst
	}
	timer := time.NewTimer(curWait)
	defer timer.Stop()

	for count.Load() < 2 {
		select {
		case <-decoyEOF:
			return
		case <-maxTimer.C:
			return
		case <-timer.C:
			return
		case <-notify:
			if count.Load() >= 2 {
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(cfg.NSTAfterFirst)
		}
	}
}

func readInitialClientHello(conn net.Conn) (raw []byte, recLen int, looksTLS bool, err error) {
	buf := make([]byte, tlsrecord.HeaderLen+tlsrecord.MaxPlaintextLen)
	n, err := conn.Read(buf)
	if n == 0 {
		return nil, 0, false, err
	}
	raw = append(raw, buf[:n]...)

	// Immediately abort waiting for non-TLS traffic (defends 1-byte active probers).
	if raw[0] != tlsrecord.TypeHandshake {
		return raw, 0, false, nil
	}
	if len(raw) >= 2 && raw[1] != 0x03 {
		return raw, 0, false, nil
	}
	if len(raw) >= 3 && raw[2] > 0x03 {
		return raw, 0, false, nil
	}

	for len(raw) < tlsrecord.HeaderLen {
		if err != nil {
			return raw, 0, false, err
		}
		m, rerr := conn.Read(buf[:tlsrecord.HeaderLen-len(raw)])
		if m > 0 {
			raw = append(raw, buf[:m]...)
			if len(raw) >= 2 && raw[1] != 0x03 {
				return raw, 0, false, nil
			}
			if len(raw) >= 3 && raw[2] > 0x03 {
				return raw, 0, false, nil
			}
		}
		if rerr != nil {
			return raw, 0, false, rerr
		}
	}

	recLen = int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 42 || recLen > tlsrecord.MaxPlaintextLen {
		return raw, 0, false, nil
	}
	need := tlsrecord.HeaderLen + recLen
	for len(raw) < need {
		if err != nil {
			return raw, 0, false, err
		}
		rem := need - len(raw)
		m, rerr := conn.Read(buf[:rem])
		if m > 0 {
			raw = append(raw, buf[:m]...)
		}
		if rerr != nil {
			return raw, 0, false, rerr
		}
	}
	return raw, recLen, true, nil
}

func readInitialServerBurst(decoy net.Conn) (burst []byte, shRecLen int, ok bool) {
	tmp := make([]byte, 32*1024)
	for {
		n, err := decoy.Read(tmp)
		if n > 0 {
			burst = append(burst, tmp[:n]...)
		}
		if len(burst) >= tlsrecord.HeaderLen {
			if burst[0] != tlsrecord.TypeHandshake || burst[1] != 0x03 || burst[2] > 0x03 {
				return burst, 0, false
			}
			shRecLen = int(binary.BigEndian.Uint16(burst[3:5]))
			if shRecLen < 42 || shRecLen > tlsrecord.MaxPlaintextLen {
				return burst, 0, false
			}
			if len(burst) >= tlsrecord.HeaderLen+shRecLen {
				return burst, shRecLen, true
			}
		}
		if err != nil {
			return burst, 0, false
		}
		if len(burst) > 64*1024 {
			return burst, 0, false
		}
	}
}

func completeTLSRecordsEnd(data []byte) int {
	pos := 0
	for pos+tlsrecord.HeaderLen <= len(data) {
		var hdr [tlsrecord.HeaderLen]byte
		copy(hdr[:], data[pos:pos+tlsrecord.HeaderLen])
		if !tlsrecord.IsValidRecordHeader(hdr) {
			break
		}
		rl := int(binary.BigEndian.Uint16(hdr[3:5]))
		if pos+tlsrecord.HeaderLen+rl > len(data) {
			break
		}
		pos += tlsrecord.HeaderLen + rl
	}
	return pos
}

// memoryKeyLog captures SERVER_TRAFFIC_SECRET_0 strictly in RAM (never touches disk)
// so the client can cryptographically verify relayed decoy NewSessionTicket records.
type memoryKeyLog struct {
	mu               sync.Mutex
	serverAppSecret0 []byte
}

func (m *memoryKeyLog) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "SERVER_TRAFFIC_SECRET_0" {
			if sec, err := hex.DecodeString(fields[2]); err == nil {
				m.mu.Lock()
				m.serverAppSecret0 = sec
				m.mu.Unlock()
			}
		}
	}
	return len(p), nil
}

func (m *memoryKeyLog) getServerAppSecret0() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.serverAppSecret0) == 0 {
		return nil
	}
	return append([]byte(nil), m.serverAppSecret0...)
}

func (m *memoryKeyLog) zeroize() {
	m.mu.Lock()
	defer m.mu.Unlock()
	vcrypto.Zeroize(m.serverAppSecret0)
	m.serverAppSecret0 = nil
}

// veilClientConn sits between uTLS and the raw TCP socket during Phase 1.
// It performs dual-candidate ServerRandom unmasking on the first encrypted
// handshake record and serves strictly ONE TLS record per Read boundary so uTLS
// never over-reads post-handshake NewSessionTicket or ServerSwitch records.
type veilClientConn struct {
	net.Conn
	br *bufio.Reader

	chHandshake []byte
	mask        []byte
	ecdheKey    *ecdh.PrivateKey
	mlkemDK     *mlkem.DecapsulationKey768
	mlkemEcdhe  *ecdh.PrivateKey

	inspected        bool
	authenticated    bool
	origServerRandom [32]byte
	cipherSuite      uint16

	queue   [][]byte
	current []byte
}

func (v *veilClientConn) Read(b []byte) (int, error) {
	if !v.inspected {
		if err := v.inspectServerHello(); err != nil {
			// Pass through any already buffered records or return error.
			if len(v.queue) == 0 && len(v.current) == 0 {
				return 0, err
			}
		}
	}
	if len(v.current) == 0 {
		if len(v.queue) > 0 {
			v.current = v.queue[0]
			v.queue = v.queue[1:]
		} else {
			rec, err := tlsrecord.ReadRecord(v.br, tlsrecord.MaxCiphertextLen)
			if err != nil {
				return 0, err
			}
			v.current = rec.Raw()
		}
	}
	n := copy(b, v.current)
	v.current = v.current[n:]
	return n, nil
}

func (v *veilClientConn) inspectServerHello() error {
	v.inspected = true

	shRec, err := tlsrecord.ReadRecord(v.br, tlsrecord.MaxCiphertextLen)
	if err != nil {
		return err
	}
	v.queue = append(v.queue, shRec.Raw())

	if shRec.Type() != tlsrecord.TypeHandshake {
		return nil
	}
	shInfo, err := tlsrecord.ParseServerHello(shRec.Payload)
	if err != nil || !shInfo.SupportsTLS13 || shInfo.IsHRR || !shInfo.HasServerShare {
		return nil
	}

	// Read until the first encrypted TLS 1.3 handshake record (skipping optional CCS).
	var firstAppRec tlsrecord.Record
	foundApp := false
	for i := 0; i < 4; i++ {
		rec, rerr := tlsrecord.ReadRecord(v.br, tlsrecord.MaxCiphertextLen)
		if rerr != nil {
			return rerr
		}
		v.queue = append(v.queue, rec.Raw())
		if rec.Type() == tlsrecord.TypeChangeCipherSpec {
			continue
		}
		if rec.Type() == tlsrecord.TypeApplicationData {
			firstAppRec = rec
			foundApp = true
		}
		break
	}
	if !foundApp {
		return nil
	}

	// Compute TLS 1.3 ECDHE / hybrid ML-KEM shared secret using our uTLS ephemeral key.
	sharedSecret, err := v.computeTLS13SharedSecret(shInfo.ServerShare)
	if err != nil {
		return nil
	}
	defer vcrypto.Zeroize(sharedSecret)

	// Candidate 1: unmask ServerHello.Random (R_orig = R_wire XOR mask).
	shCand := append([]byte(nil), shRec.Payload...)
	var origRand [32]byte
	for i := range origRand {
		origRand[i] = shInfo.Random[i] ^ v.mask[i]
		shCand[shInfo.RandomOffset+i] = origRand[i]
	}

	hsAEAD, hsIV, err := tlsrecord.DeriveServerHandshakeKeys(shInfo.CipherSuite, sharedSecret, v.chHandshake, shCand)
	if err != nil {
		return nil
	}
	if _, innerType, err := tlsrecord.DecryptTLS13InnerPlaintext(hsAEAD, hsIV, 0, firstAppRec); err == nil && innerType == tlsrecord.TypeHandshake {
		// Cryptographically proven authentic Veil22 server! Restore R_orig before uTLS reads ServerHello.
		copy(v.queue[0][tlsrecord.HeaderLen+shInfo.RandomOffset:tlsrecord.HeaderLen+shInfo.RandomOffset+32], origRand[:])
		v.authenticated = true
		v.origServerRandom = origRand
		v.cipherSuite = shInfo.CipherSuite
	}
	return nil
}

func (v *veilClientConn) computeTLS13SharedSecret(share tlsrecord.KeyShare) ([]byte, error) {
	switch share.Group {
	case tlsrecord.GroupX25519:
		if v.ecdheKey == nil || len(share.Data) != 32 {
			return nil, errors.New("missing X25519 key")
		}
		peer, err := ecdh.X25519().NewPublicKey(share.Data)
		if err != nil {
			return nil, err
		}
		return v.ecdheKey.ECDH(peer)
	case tlsrecord.GroupX25519MLKEM768:
		if v.mlkemDK == nil || v.mlkemEcdhe == nil || len(share.Data) != vcrypto.MLKEM768CT+32 {
			return nil, errors.New("missing X25519MLKEM768 keys")
		}
		pqSS, err := v.mlkemDK.Decapsulate(share.Data[:vcrypto.MLKEM768CT])
		if err != nil {
			return nil, err
		}
		peer, err := ecdh.X25519().NewPublicKey(share.Data[vcrypto.MLKEM768CT:])
		if err != nil {
			vcrypto.Zeroize(pqSS)
			return nil, err
		}
		ecSS, err := v.mlkemEcdhe.ECDH(peer)
		if err != nil {
			vcrypto.Zeroize(pqSS)
			return nil, err
		}
		out := make([]byte, 0, len(pqSS)+len(ecSS))
		out = append(out, pqSS...)
		out = append(out, ecSS...)
		vcrypto.Zeroize(pqSS)
		vcrypto.Zeroize(ecSS)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported TLS 1.3 server key share group 0x%04x", share.Group)
	}
}

func (v *veilClientConn) readNextRecord() (tlsrecord.Record, error) {
	if len(v.current) > 0 {
		// Preserve any unread bytes following the first record inside v.br.
		rs := make([]io.Reader, 0, 2+len(v.queue))
		rs = append(rs, bytes.NewReader(v.current))
		v.current = nil
		for _, q := range v.queue {
			rs = append(rs, bytes.NewReader(q))
		}
		v.queue = nil
		rs = append(rs, v.br)
		v.br = bufio.NewReaderSize(io.MultiReader(rs...), 32*1024)
		return tlsrecord.ReadRecord(v.br, tlsrecord.MaxCiphertextLen)
	}
	if len(v.queue) > 0 {
		raw := v.queue[0]
		v.queue = v.queue[1:]
		return tlsrecord.ReadRecord(bytes.NewReader(raw), tlsrecord.MaxCiphertextLen)
	}
	return tlsrecord.ReadRecord(v.br, tlsrecord.MaxCiphertextLen)
}

func (v *veilClientConn) drainUnreadPrefix() []byte {
	var out []byte
	if len(v.current) > 0 {
		out = append(out, v.current...)
		v.current = nil
	}
	for _, q := range v.queue {
		out = append(out, q...)
	}
	v.queue = nil
	if n := v.br.Buffered(); n > 0 {
		rem := make([]byte, n)
		_, _ = io.ReadFull(v.br, rem)
		out = append(out, rem...)
	}
	return out
}

// DialPhantom connects to a Veil22 Phantom-TLS server using a genuine uTLS
// browser ClientHello, verifies the zero-overhead ServerRandom XOR proof,
// verifies any genuine relayed NewSessionTicket records, and completes the
// post-quantum hybrid (X25519 + ML-KEM-768) forward-secret session switch.
func DialPhantom(ctx context.Context, cfg *PhantomClientConfig) (*RecordConn, *HandshakeResult, error) {
	if cfg == nil || cfg.ServerPublicKey == nil {
		return nil, nil, errors.New("missing server public key")
	}
	cfg.defaults()

	rawConn, err := cfg.DialContext(ctx, "tcp", cfg.ServerAddr)
	if err != nil {
		return nil, nil, err
	}
	platform.TuneTCP(rawConn)
	_ = rawConn.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))

	keyLog := &memoryKeyLog{}
	defer keyLog.zeroize()

	vc := &veilClientConn{
		Conn: rawConn,
		br:   bufio.NewReaderSize(rawConn, 32*1024),
	}

	rootCAs := cfg.RootCAs
	if rootCAs == nil && !cfg.InsecureSkipDecoyVerify {
		rootCAs = platform.SystemRootCAs()
	}
	tlsCfg := &utls.Config{
		ServerName:         cfg.SNI,
		RootCAs:            rootCAs,
		InsecureSkipVerify: cfg.InsecureSkipDecoyVerify,
		KeyLogWriter:       keyLog,
		MinVersion:         utls.VersionTLS13,
	}
	uConn := utls.UClient(vc, tlsCfg, ResolveUTLSFingerprint(cfg.Fingerprint))
	// BuildHandshakeState() with ClientSessionCache == nil never loads a resumption PSK
	// and marks clientHelloBuildStatus = BuildByUtls so HandshakeContext transmits our
	// exact patched ClientHello.Raw without rebuilding or regenerating KeyShareKeys.
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("build uTLS ClientHello: %w", err)
	}

	// Ensure a 32-byte legacy_session_id exists (RFC 8446 §4.1.2 middlebox compat).
	if len(uConn.HandshakeState.Hello.SessionId) != 32 {
		uConn.HandshakeState.Hello.SessionId = make([]byte, 32)
		if err := uConn.MarshalClientHello(); err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("marshal uTLS ClientHello: %w", err)
		}
	}

	rawCH := uConn.HandshakeState.Hello.Raw
	chInfo, err := tlsrecord.ParseClientHello(rawCH)
	if err != nil || !chInfo.SupportsTLS13 || len(chInfo.SessionID) != 32 {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("%w: parse error=%v", ErrUnsupportedClientHello, err)
	}

	cPubBytes, _, ok := chInfo.ExtractAuthX25519()
	if !ok {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("%w: no X25519 key share", ErrUnsupportedClientHello)
	}

	ksk := uConn.HandshakeState.State13.KeyShareKeys
	if ksk == nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("%w: nil KeyShareKeys", ErrUnsupportedClientHello)
	}
	var authPriv *ecdh.PrivateKey
	if ksk.Ecdhe != nil && bytes.Equal(ksk.Ecdhe.PublicKey().Bytes(), cPubBytes) {
		authPriv = ksk.Ecdhe
	} else if ksk.MlkemEcdhe != nil && bytes.Equal(ksk.MlkemEcdhe.PublicKey().Bytes(), cPubBytes) {
		authPriv = ksk.MlkemEcdhe
	}
	if authPriv == nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("%w: ephemeral private key did not match key share", ErrUnsupportedClientHello)
	}

	ecdhSS, err := authPriv.ECDH(cfg.ServerPublicKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	defer vcrypto.Zeroize(ecdhSS)

	authKey := vcrypto.DeriveKey(vcrypto.CtxClientHelloAuth, ecdhSS, cfg.IdentityPSK[:], chInfo.Random[:20])
	defer vcrypto.Zeroize(authKey)

	authAEAD, err := vcrypto.NewAES256GCM(authKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	uid := vcrypto.UserID(cfg.UserPSK[:])
	pt := encodeClientHelloPlaintext(uid, cfg.Now().Unix())

	chZeroed := make([]byte, len(rawCH))
	copy(chZeroed, rawCH)
	clear(chZeroed[chInfo.SessionIDOffset : chInfo.SessionIDOffset+32])

	sessionID := authAEAD.Seal(nil, chInfo.Random[20:32], pt[:], chZeroed)
	copy(uConn.HandshakeState.Hello.SessionId, sessionID)
	copy(rawCH[chInfo.SessionIDOffset:chInfo.SessionIDOffset+32], sessionID)

	chHash := vcrypto.Sum256(rawCH)
	mask := vcrypto.DeriveKey(vcrypto.CtxServerRandomMask, authKey, chHash[:])
	defer vcrypto.Zeroize(mask)

	vc.chHandshake = append([]byte(nil), rawCH...)
	vc.mask = mask
	vc.ecdheKey = ksk.Ecdhe
	vc.mlkemDK = ksk.Mlkem
	vc.mlkemEcdhe = ksk.MlkemEcdhe

	// Execute genuine TLS 1.3 handshake with real X.509 certificate verification!
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("TLS 1.3 handshake failed: %w", err)
	}

	// If ServerRandom XOR verification did NOT succeed, we completed a genuine TLS 1.3
	// handshake with the real decoy server (MITM hijack / rejected timestamp / replay).
	// Perform benign cover HTTP traffic and close gracefully with real close_notify!
	if !vc.authenticated {
		sendBenignCoverRequest(uConn, cfg.SNI, cfg.SpiderPath)
		_ = uConn.Close()
		return nil, nil, ErrDecoyFallbackDetected
	}

	// Detach from uConn WITHOUT calling uConn.Close() (no close_notify alert!).
	// Build Phase 2 ClientSwitch with ephemeral X25519 (+ optional ML-KEM-768).
	cEphPriv, err := vcrypto.GenerateX25519()
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	var (
		cFlags  byte
		mlkemDK *mlkem.DecapsulationKey768
		mlkemEK []byte
	)
	if cfg.EnablePQ {
		mlkemDK, err = vcrypto.GenerateMLKEM768()
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		mlkemEK = mlkemDK.EncapsulationKey().Bytes()
		cFlags |= switchFlagPQ
	}

	var userProof [16]byte
	up := vcrypto.DeriveKeyLen(vcrypto.CtxUserProof, 16, cfg.UserPSK[:], authKey, vc.origServerRandom[:])
	copy(userProof[:], up)
	vcrypto.Zeroize(up)

	padLen := cfg.PaddingScheme.SwitchPaddingLen()
	maxPad := MaxRecordPlaintext - (1 + 1 + 1 + 16 + 32 + 2 + len(mlkemEK) + 16 + 2)
	if padLen > maxPad {
		padLen = maxPad
	}
	if padLen < 0 {
		padLen = 0
	}

	csPlain := encodeClientSwitch(cfg.CipherID, cFlags, userProof, cEphPriv.PublicKey().Bytes(), mlkemEK, cfg.PaddingScheme.Digest, padLen)
	csHash := vcrypto.Sum256(csPlain)

	initC2SKey := vcrypto.DeriveKey(vcrypto.CtxInitC2S, authKey, vc.origServerRandom[:], chHash[:])
	defer vcrypto.Zeroize(initC2SKey)
	initC2SAEAD, err := vcrypto.NewAES256GCM(initC2SKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	var zeroNonce [vcrypto.NonceSize]byte
	var hdr5 [tlsrecord.HeaderLen]byte
	hdr5[0] = tlsrecord.TypeApplicationData
	hdr5[1] = 0x03
	hdr5[2] = 0x03
	binary.BigEndian.PutUint16(hdr5[3:5], uint16(len(csPlain)+vcrypto.AEADTagSize))
	csCT := initC2SAEAD.Seal(nil, zeroNonce[:], csPlain, hdr5[:])
	vcrypto.Zeroize(csPlain)

	if err := tlsrecord.WriteAppData(rawConn, csCT); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	initS2CKey := vcrypto.DeriveKey(vcrypto.CtxInitS2C, authKey, vc.origServerRandom[:], chHash[:], csHash[:])
	defer vcrypto.Zeroize(initS2CKey)
	initS2CAEAD, err := vcrypto.NewAES256GCM(initS2CKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	// Prepare decoy TLS 1.3 SERVER_TRAFFIC_SECRET_0 verifier for genuine relayed NewSessionTickets.
	var (
		nstAEAD cipher.AEAD
		nstIV   [12]byte
		nstSeq  uint64
	)
	if sAppSec := keyLog.getServerAppSecret0(); len(sAppSec) > 0 {
		nstAEAD, nstIV, _ = tlsrecord.DeriveTrafficKeysFromSecret(vc.cipherSuite, sAppSec)
		vcrypto.Zeroize(sAppSec)
	}

	// Wait for ServerSwitch while verifying and absorbing any genuine relayed NewSessionTickets.
	var ssPlain []byte
	for {
		rec, rerr := vc.readNextRecord()
		if rerr != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("await ServerSwitch: %w", rerr)
		}
		if rec.Type() != tlsrecord.TypeApplicationData {
			_, _ = rawConn.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("unexpected record type 0x%02x awaiting ServerSwitch", rec.Type())
		}
		if pt, oerr := initS2CAEAD.Open(nil, zeroNonce[:], rec.Payload, rec.Header[:]); oerr == nil {
			ssPlain = pt
			break
		}
		// Must be a cryptographically valid decoy post-handshake record (NewSessionTicket, inner type 0x16).
		if nstAEAD != nil && nstSeq < maxRelayedNSTRecords {
			if _, innerType, derr := tlsrecord.DecryptTLS13InnerPlaintext(nstAEAD, nstIV, nstSeq, rec); derr == nil && innerType == tlsrecord.TypeHandshake {
				nstSeq++
				continue
			}
		}
		// Neither ServerSwitch nor genuine decoy NST -> tampered record!
		_, _ = rawConn.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
		_ = rawConn.Close()
		return nil, nil, ErrRecordAuthFailed
	}

	ephSS, pqSS, pqEnabled, updatedScheme, err := finishClientSwitch(ssPlain, cEphPriv, cfg.EnablePQ, mlkemDK)
	if err != nil {
		if errors.Is(err, ErrBadSwitch) {
			_, _ = rawConn.Write(tlsrecord.BuildFakeEncryptedAlertRecord())
		}
		_ = rawConn.Close()
		return nil, nil, err
	}
	defer vcrypto.Zeroize(ephSS)
	defer vcrypto.Zeroize(pqSS)

	keys, err := vcrypto.DeriveSessionKeys(cfg.CipherID, ephSS, pqSS, ecdhSS, cfg.UserPSK[:], vc.origServerRandom[:], chHash[:])
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	defer keys.Zeroize()

	_ = rawConn.SetDeadline(time.Time{})
	var sessionUnderlying net.Conn = rawConn
	if rem := vc.drainUnreadPrefix(); len(rem) > 0 {
		sessionUnderlying = NewPrefixedConn(rawConn, rem)
	}
	rc, err := NewRecordConn(sessionUnderlying, FramingTLS13, keys, true)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	return rc, &HandshakeResult{
		User:          NewUserEntry("", cfg.UserPSK),
		CipherID:      cfg.CipherID,
		PQEnabled:     pqEnabled,
		NSTRelayed:    int(nstSeq),
		UpdatedScheme: updatedScheme,
		SNI:           cfg.SNI,
	}, nil
}

func sendBenignCoverRequest(uConn *utls.UConn, sni, path string) {
	_ = uConn.SetDeadline(time.Now().Add(3 * time.Second))
	path = strings.NewReplacer("\r", "", "\n", "").Replace(path)
	sni = strings.NewReplacer("\r", "", "\n", "").Replace(sni)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	proto := uConn.ConnectionState().NegotiatedProtocol
	if proto == "h2" {
		// Minimal valid RFC 9113 HTTP/2 connection preface + empty SETTINGS frame + GOAWAY.
		preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		emptySettings := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = uConn.Write(append(preface, emptySettings...))
		buf := make([]byte, 1024)
		_, _ = uConn.Read(buf)
		return
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nConnection: close\r\n\r\n", path, sni)
	_, _ = uConn.Write([]byte(req))
	_, _ = io.CopyN(io.Discard, uConn, 8192)
}
