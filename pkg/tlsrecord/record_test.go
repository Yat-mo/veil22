package tlsrecord

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFakeAlertRecordAndSpecialRandoms(t *testing.T) {
	rec := BuildFakeEncryptedAlertRecord()
	if len(rec) != 24 {
		t.Fatalf("expected 24B alert record, got %d", len(rec))
	}
	if rec[0] != TypeApplicationData || rec[1] != 0x03 || rec[2] != 0x03 {
		t.Fatalf("unexpected alert header: %x", rec[:3])
	}
	if binary.BigEndian.Uint16(rec[3:5]) != EncryptedAlertLen {
		t.Fatalf("unexpected alert length: %d", binary.BigEndian.Uint16(rec[3:5]))
	}
	if !IsSpecialServerRandom(HelloRetryRequestRandom) {
		t.Fatal("HRR random not flagged")
	}
	var dg [32]byte
	copy(dg[24:31], DowngradeSentinelPrefix)
	dg[31] = 0x01
	if !IsSpecialServerRandom(dg) {
		t.Fatal("TLS 1.2 downgrade sentinel not flagged")
	}
	var normal [32]byte
	normal[0] = 0x42
	if IsSpecialServerRandom(normal) {
		t.Fatal("normal random falsely flagged")
	}
}

func TestReadRecordRejectsNonTLS(t *testing.T) {
	if _, err := ReadRecord(bytes.NewReader([]byte("GET / HTTP/1.1\r\n")), MaxCiphertextLen); err == nil {
		t.Fatal("expected error for HTTP bytes")
	}
}
