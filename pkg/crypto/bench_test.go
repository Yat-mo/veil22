package crypto

import (
	"encoding/binary"
	"testing"
	"time"
)

func BenchmarkDeriveKey(b *testing.B) {
	p1 := make([]byte, 32)
	p2 := make([]byte, 32)
	p3 := make([]byte, 20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = DeriveKey(CtxClientHelloAuth, p1, p2, p3)
	}
}

func BenchmarkDeriveSessionKeys(b *testing.B) {
	k := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sk, _ := DeriveSessionKeys(CipherAES256GCM, k, k, k, k, k, k)
		sk.Zeroize()
	}
}

func BenchmarkReplayCheckAndAdd(b *testing.B) {
	rf := NewReplayFilter(DefaultReplayWindow, 1<<20)
	base := time.Now()
	var tok [32]byte
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(tok[:8], uint64(i))
		// Advance clock slowly so expired entries rotate cleanly, never wedging at 1M cap.
		now := base.Add(time.Duration(i/4096) * time.Second)
		_ = rf.CheckAndAdd(tok, now)
	}
}

func BenchmarkReplayCheckAndAdd_AtCapacity(b *testing.B) {
	const capN = 10000
	rf := NewReplayFilter(DefaultReplayWindow, capN)
	now := time.Now()
	var tok [32]byte
	for i := 0; i < capN; i++ {
		binary.LittleEndian.PutUint64(tok[:8], uint64(i))
		rf.CheckAndAdd(tok, now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(tok[:8], uint64(capN+i))
		_ = rf.CheckAndAdd(tok, now.Add(time.Millisecond))
	}
}
