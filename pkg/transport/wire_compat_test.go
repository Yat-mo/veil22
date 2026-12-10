package transport

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"hash"
	"net"
	"testing"

	vcrypto "veil22/pkg/crypto"
)

// In-memory wire with precise record boundaries from the production writer.
// This uses only synthetic fixtures, never node keys or live sockets.
type transcriptWire struct {
	net.Conn
	bytes.Buffer
	sum hash.Hash
}

func (w *transcriptWire) Read(p []byte) (int, error) { return w.Buffer.Read(p) }
func (w *transcriptWire) Write(p []byte) (int, error) {
	_, _ = w.sum.Write(p)
	return w.Buffer.Write(p)
}
func (*transcriptWire) Close() error { return nil }

func TestKnownWireTranscript(t *testing.T) {
	sum := sha256.New()
	for _, id := range []vcrypto.CipherID{vcrypto.CipherAES128GCM, vcrypto.CipherAES256GCM, vcrypto.CipherChaCha20Poly1305} {
		keys, err := vcrypto.DeriveSessionKeys(id, bytes.Repeat([]byte{1}, 32), nil, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 32))
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []FramingMode{FramingDirect, FramingTLS13} {
			for _, client := range []bool{false, true} {
				wire := &transcriptWire{sum: sum}
				tx, err := NewRecordConn(wire, mode, keys, client)
				if err != nil {
					t.Fatal(err)
				}
				rx, err := NewRecordConn(wire, mode, keys, !client)
				if err != nil {
					t.Fatal(err)
				}
				scratch := make([]byte, MaxRecordPlaintext+vcrypto.AEADTagSize)
				for i, n := range []int{0, 1, 127, 2048, MaxRecordPlaintext, 513, 7} {
					payload := make([]byte, n)
					for j := range payload {
						payload[j] = byte(j*31 + i)
					}
					rekey := i == 2 || i == 4
					if rekey {
						err = tx.WriteRecordAndRekey(payload)
					} else {
						err = tx.WriteRecord(payload)
					}
					if err != nil {
						t.Fatal(err)
					}
					got, err := rx.ReadRecordInto(scratch)
					if err != nil || !bytes.Equal(got, payload) {
						t.Fatalf("id=%d mode=%d client=%t n=%d err=%v", id, mode, client, n, err)
					}
					if rekey {
						if err := rx.RekeyRead(); err != nil {
							t.Fatal(err)
						}
					}
				}
				_ = tx.Close()
				_ = rx.Close()
			}
		}
		keys.Zeroize()
	}
	// Filled from the unmodified 72581b3 production writer and independently
	// checked by the paired reader above. A wire change requires explicit review.
	const want = "249730eef751ce9ac54af9b6961119af2f2cb9429de028e0a75aac73fe82d216"
	if got := fmt.Sprintf("%x", sum.Sum(nil)); got != want {
		t.Errorf("wire transcript SHA-256: %s", got)
	}
}
