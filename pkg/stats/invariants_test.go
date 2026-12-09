package stats

import (
	"math"
	"testing"
	"time"
)

// Counterexample for uint64 underflow in Snapshot() when Reset() zeroes txBytes/rxBytes
// between Snapshot's atomic load and mutex acquisition.
func TestSnapshotResetNoUint64Underflow(t *testing.T) {
	c := New()
	c.AddTx(1_000_000)
	c.AddRx(2_000_000)
	c.mu.Lock()
	c.lastTime = time.Now().Add(-time.Second)
	c.lastTx = 1_000_000
	c.lastRx = 2_000_000
	c.mu.Unlock()

	// Simulate Snapshot reading tx=0 right after Reset's txBytes.Store(0) before Reset locks c.mu.
	c.txBytes.Store(0)
	c.rxBytes.Store(0)
	snap := c.Snapshot()
	if math.IsNaN(snap.TxRateBps) || math.IsInf(snap.TxRateBps, 0) || snap.TxRateBps < 0 || snap.TxRateBps > 1e12 {
		t.Fatalf("TxRateBps underflowed/corrupted: %g", snap.TxRateBps)
	}
	if math.IsNaN(snap.RxRateBps) || math.IsInf(snap.RxRateBps, 0) || snap.RxRateBps < 0 || snap.RxRateBps > 1e12 {
		t.Fatalf("RxRateBps underflowed/corrupted: %g", snap.RxRateBps)
	}
}
