package crypto

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestReplayFilterAtCapacityNoFullScan(t *testing.T) {
	const capN = 20000
	rf := NewReplayFilter(time.Minute, capN)
	t0 := time.Unix(1_796_740_000, 0)
	var tok [32]byte
	for i := 0; i < capN; i++ {
		binary.LittleEndian.PutUint64(tok[:8], uint64(i))
		if !rf.CheckAndAdd(tok, t0) {
			t.Fatalf("failed inserting %d", i)
		}
	}
	// 5000 rejections while unexpired must be fast (O(1) per call, not 5000*20000 = 1e8 map iterations).
	start := time.Now()
	for i := 0; i < 5000; i++ {
		binary.LittleEndian.PutUint64(tok[:8], uint64(capN+i))
		if rf.CheckAndAdd(tok, t0.Add(time.Second)) {
			t.Fatalf("accepted token while full and unexpired")
		}
	}
	elapsed := time.Since(start)
	if elapsed > 20*time.Millisecond {
		t.Fatalf("ReplayFilter at-capacity rejection too slow (O(N) scan regression): %v for 5000 calls", elapsed)
	}
	// Once earliest entries expire, fresh token must be accepted immediately.
	binary.LittleEndian.PutUint64(tok[:8], 999999)
	if !rf.CheckAndAdd(tok, t0.Add(time.Minute)) {
		t.Fatalf("failed accepting token after replay window elapsed")
	}
}

func TestMakeNonceInjective(t *testing.T) {
	var iv [NonceSize]byte
	for i := range iv {
		iv[i] = byte(i * 17)
	}
	seen := make(map[[NonceSize]byte]uint64, 4096)
	for seq := uint64(0); seq < 4096; seq++ {
		n := MakeNonce(iv, seq)
		if prev, dup := seen[n]; dup {
			t.Fatalf("nonce collision between seq %d and %d", prev, seq)
		}
		seen[n] = seq
	}
}
