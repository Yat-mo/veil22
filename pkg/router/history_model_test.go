package router

import (
	"sync"
	"testing"
)

// Exhaust the ring's reachable (count,head) control states and every observable
// prefix length. Distinct IDs label arbitrary records; indexing ignores payload.
// Sequential states start empty, take one append step, and wrap. Clear returns
// to (0,0) without resetting the lifetime ID or lifetime counters.
func TestHistoryRingFiniteModel(t *testing.T) {
	r := New(ModeRule, nil)
	d := makeDecision(ActionProxy, "probe")
	seen := map[[2]int]bool{}
	for writes := 0; writes < 2*maxRecentRecords; writes++ {
		seen[[2]int{r.recCount, r.recHead}] = true
		for limit := 0; limit <= maxRecentRecords; limit++ {
			got := r.RecentConnectionsLimit(limit)
			wantLen := min(writes, maxRecentRecords, limit)
			if len(got) != wantLen {
				t.Fatalf("writes=%d limit=%d len=%d", writes, limit, len(got))
			}
			for i, rec := range got {
				if rec.ID != uint64(writes-i) {
					t.Fatalf("writes=%d limit=%d i=%d id=%d", writes, limit, i, rec.ID)
				}
			}
		}
		r.RecordEvent("tcp", "example.test", d)
	}
	if len(seen) != 2*maxRecentRecords {
		t.Fatal("missed control states:", len(seen))
	}
	r.ClearConnections()
	if len(r.RecentConnections()) != 0 {
		t.Fatal("clear retained rows")
	}
	r.RecordEvent("tcp", "example.test", d)
	if got := r.RecentConnections(); len(got) != 1 || got[0].ID != 2*maxRecentRecords+1 {
		t.Fatal("clear reset or retained IDs")
	}
	_, proxy, _, tcp, _ := r.CountsDetailed()
	if proxy != 2*maxRecentRecords+1 || tcp != proxy {
		t.Fatal("clear changed lifetime counters")
	}
}

func TestConcurrentHistoryIDsFollowAppendOrder(t *testing.T) {
	r := New(ModeRule, nil)
	for round := 0; round < 16; round++ {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 32; i++ {
					r.RecordEvent("tcp", "example.test", makeDecision(ActionDirect, "probe"))
				}
			}()
		}
		close(start)
		wg.Wait()
		rows := r.RecentConnections()
		for i := 1; i < len(rows); i++ {
			if rows[i-1].ID != rows[i].ID+1 {
				t.Fatalf("adjacent newest-first IDs %d then %d", rows[i-1].ID, rows[i].ID)
			}
		}
	}
}
