package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestCiphersAndRekey(t *testing.T) {
	for _, cid := range []CipherID{CipherAES128GCM, CipherAES256GCM, CipherChaCha20Poly1305} {
		key := DeriveKeyLen("test-key", cid.KeySize(), []byte("seed"))
		var iv [NonceSize]byte
		copy(iv[:], DeriveKeyLen("test-iv", NonceSize, []byte("seed")))

		aead, err := NewAEAD(cid, key)
		if err != nil {
			t.Fatalf("%s: NewAEAD: %v", cid, err)
		}
		n0 := MakeNonce(iv, 0)
		n1 := MakeNonce(iv, 1)
		if n0 == n1 {
			t.Fatalf("%s: nonce collision", cid)
		}
		plain := []byte("hello veil22 censorship resistance")
		aad := []byte{0x17, 0x03, 0x03, 0x00, 0x32}
		ct := aead.Seal(nil, n0[:], plain, aad)
		got, err := aead.Open(nil, n0[:], ct, aad)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%s: roundtrip failed: %v", cid, err)
		}
		// Tampered AAD must fail
		aad[4] ^= 0x01
		if _, err := aead.Open(nil, n0[:], ct, aad); err == nil {
			t.Fatalf("%s: tampered AAD accepted", cid)
		}
		// Rekey diverges deterministically
		k2, iv2 := Rekey(cid, key, iv, 42)
		if bytes.Equal(k2, key) || iv2 == iv {
			t.Fatalf("%s: rekey did not change key/iv", cid)
		}
		Zeroize(key)
		for _, b := range key {
			if b != 0 {
				t.Fatalf("Zeroize failed")
			}
		}
	}
}

func TestMLKEM768Roundtrip(t *testing.T) {
	dk, err := GenerateMLKEM768()
	if err != nil {
		t.Fatal(err)
	}
	ss1, ct, err := EncapsulateMLKEM768(dk.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("ML-KEM-768 shared secret mismatch")
	}
}

func TestReplayFilterExact(t *testing.T) {
	rf := NewReplayFilter(60*time.Second, 20000)
	base := time.Unix(1700000000, 0)

	// Zero false positives across 10,000 unique tokens
	var first [32]byte
	for i := 0; i < 10000; i++ {
		var tok [32]byte
		_, _ = rand.Read(tok[:])
		if i == 0 {
			first = tok
		}
		if !rf.CheckAndAdd(tok, base) {
			t.Fatalf("false positive at token %d", i)
		}
	}
	// Exact duplicate rejected within window
	if rf.CheckAndAdd(first, base.Add(59*time.Second)) {
		t.Fatal("replayed token accepted inside 60s window")
	}
	// Accepted once window expires
	if !rf.CheckAndAdd(first, base.Add(61*time.Second)) {
		t.Fatal("expired token rejected after window")
	}
	// Capacity cap fails closed
	small := NewReplayFilter(60*time.Second, 2)
	var a, b, c [32]byte
	a[0], b[0], c[0] = 1, 2, 3
	if !small.CheckAndAdd(a, base) || !small.CheckAndAdd(b, base) {
		t.Fatal("expected first two inserts to pass")
	}
	if small.CheckAndAdd(c, base) {
		t.Fatal("expected fail-closed at capacity")
	}
}

func TestSlidingWindow(t *testing.T) {
	var sw SlidingWindow
	if !sw.Check(0) {
		t.Fatal("counter 0 must pass initially")
	}
	sw.Add(0)
	if sw.Check(0) {
		t.Fatal("duplicate counter 0 accepted")
	}
	// Out-of-order acceptance
	if !sw.Check(50) {
		t.Fatal("counter 50 must pass")
	}
	sw.Add(50)
	if !sw.Check(25) {
		t.Fatal("out-of-order counter 25 must pass")
	}
	// Check must NOT mutate state
	if !sw.Check(25) {
		t.Fatal("Check mutated sliding window")
	}
	sw.Add(25)
	if sw.Check(25) {
		t.Fatal("duplicate counter 25 accepted")
	}
	// Jump past window size
	sw.Add(20000)
	if sw.Check(50) {
		t.Fatal("stale counter behind window accepted")
	}
}
