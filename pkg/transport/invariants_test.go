package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"testing"
	"time"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
)

// Concrete counterexample: tsSec = now + 10_000_000_000 (fits in 48-bit wire field)
// overflows int64(diff) * time.Second to a negative time.Duration < MaxTimeDiff (30s)!
func TestDirectTimestamp48BitOverflowRejected(t *testing.T) {
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	u := NewUserEntry("u", psk)
	sc, _ := padding.Preset("off")
	now := time.Unix(1_796_740_000, 0)
	farFuture := now.Add(0)
	// Build a clock returning now + 10_000_000_000 seconds (~317 years, fits in uint48).
	futureClock := func() time.Time { return time.Unix(now.Unix()+10_000_000_000, 0) }
	_ = farFuture

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvErr := make(chan error, 1)
	go func() {
		rc, _, err := AcceptDirect(c2, &DirectServerConfig{
			PrivateKey:    priv,
			IdentityPSK:   psk,
			Users:         map[[vcrypto.UserIDSize]byte]UserEntry{u.ID: u},
			MaxTimeDiff:   30 * time.Second,
			PaddingScheme: sc,
			CloseStrategy: CloseUniformRST,
			Now:           func() time.Time { return now },
		})
		if rc != nil {
			_ = rc.Close()
		}
		srvErr <- err
	}()

	rc, _, cerr := DialDirect(context.Background(), &DirectClientConfig{
		ServerAddr:      "pipe",
		ServerPublicKey: priv.PublicKey(),
		IdentityPSK:     psk,
		UserPSK:         psk,
		CipherID:        vcrypto.CipherAES256GCM,
		EnablePQ:        false,
		PaddingScheme:   sc,
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return c1, nil },
		Now:             futureClock,
	})
	if rc != nil {
		_ = rc.Close()
	}
	serr := <-srvErr
	if serr == nil || cerr == nil {
		t.Fatalf("SECURITY BYPASS: AcceptDirect accepted timestamp +10e9s in future! srvErr=%v cliErr=%v", serr, cerr)
	}
}

type failOnceConn struct {
	net.Conn
	failNext bool
	writes   [][]byte
}

func (f *failOnceConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	f.writes = append(f.writes, cp)
	if f.failNext {
		f.failNext = false
		return len(p) / 2, errors.New("injected partial write failure")
	}
	return len(p), nil
}

// Invariant: A failed/partial WriteRecord MUST NOT allow the next WriteRecord to reuse
// the same AEAD (key, nonce) pair on different plaintext.
func TestRecordConnWriteErrorNeverReusesNonce(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	fc := &failOnceConn{Conn: c1, failNext: true}
	rc, err := NewRecordConn(fc, FramingDirect, keys, true)
	if err != nil {
		t.Fatal(err)
	}
	pt1 := make([]byte, 32)
	pt2 := make([]byte, 32)
	_, _ = rand.Read(pt1)
	copy(pt2, pt1)
	pt2[0] ^= 0x01

	if err := rc.WriteRecord(pt1); err == nil {
		t.Fatal("expected injected error")
	}
	if err := rc.WriteRecord(pt2); err == nil {
		// Check if ciphertext shares the exact same keystream (nonce reuse!).
		ct1 := fc.writes[0][2 : 2+32]
		ct2 := fc.writes[1][2 : 2+32]
		if (ct1[0]^ct2[0]) == 0x01 && ct1[1] == ct2[1] {
			t.Fatalf("CRITICAL AEAD NONCE REUSE: second WriteRecord reused nonce 0 after partial write error")
		}
		t.Fatalf("expected second WriteRecord after partial write failure to fail-closed")
	}
}

func TestRecordConnSeqWrapRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	rc, _ := NewRecordConn(c1, FramingDirect, keys, true)
	rc.writeSeq = math.MaxUint64
	if err := rc.WriteRecord([]byte("first")); err == nil {
		// If MaxUint64 itself was allowed, next write MUST fail instead of wrapping to 0!
		if err2 := rc.WriteRecord([]byte("wrap-to-zero")); err2 == nil {
			t.Fatalf("CRITICAL AEAD NONCE WRAP: writeSeq wrapped from MaxUint64 to 0")
		}
	}
	_ = binary.BigEndian
}
