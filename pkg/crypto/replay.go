package crypto

import (
	"math"
	"sync"
	"time"
)

const (
	DefaultReplayWindow     = 60 * time.Second
	DefaultMaxTimeDiff      = 30 * time.Second
	DefaultReplayMaxEntries = 1 << 20 // ~1M authenticated tokens (~48MB worst-case)
)

// ReplayFilter is an exact, zero-false-positive anti-replay cache inspired by
// Shadowsocks 2022 SIP022 §3.1.4 (explicitly avoiding Bloom filters).
//
// Tracks minExpiry so at-capacity rejection while no entry has expired runs in
// O(1) instead of scanning the entire map under lock.
// Callers MUST invoke CheckAndAdd ONLY AFTER AEAD authentication succeeds.
type ReplayFilter struct {
	mu         sync.Mutex
	windowNano int64
	maxEntries int
	entries    map[[32]byte]int64 // token -> unix nano expiry
	peakLen    int
	minExpiry  int64
	lastSweep  int64
}

func NewReplayFilter(window time.Duration, maxEntries int) *ReplayFilter {
	if window <= 0 {
		window = DefaultReplayWindow
	}
	if maxEntries <= 0 {
		maxEntries = DefaultReplayMaxEntries
	}
	return &ReplayFilter{
		windowNano: window.Nanoseconds(),
		maxEntries: maxEntries,
		entries:    make(map[[32]byte]int64, min(maxEntries, 1024)),
		minExpiry:  math.MaxInt64,
	}
}

// CheckAndAdd returns true if token has not been seen within the replay window
// and inserts it atomically. Returns false on replay or if the cache is full
// even after evicting expired entries (fail-closed).
func (rf *ReplayFilter) CheckAndAdd(token [32]byte, now time.Time) bool {
	nowNano := now.UnixNano()
	expiry := int64(math.MaxInt64)
	if nowNano <= math.MaxInt64-rf.windowNano {
		expiry = nowNano + rf.windowNano
	}

	rf.mu.Lock()
	defer rf.mu.Unlock()

	if exp, exists := rf.entries[token]; exists && exp > nowNano {
		return false
	}

	// Reset lastSweep on backward wall-clock jump so periodic eviction never stalls.
	if nowNano < rf.lastSweep {
		rf.lastSweep = nowNano
	}

	// Fast O(1) fail-closed rejection when full and earliest expiry is still in the future.
	atCap := len(rf.entries) >= rf.maxEntries
	if atCap && nowNano < rf.minExpiry {
		return false
	}

	if nowNano >= rf.minExpiry && (atCap || nowNano-rf.lastSweep >= rf.windowNano/2) {
		nextMin := int64(math.MaxInt64)
		for k, exp := range rf.entries {
			if exp <= nowNano {
				delete(rf.entries, k)
			} else if exp < nextMin {
				nextMin = exp
			}
		}
		rf.minExpiry = nextMin
		rf.lastSweep = nowNano
		// Release backing memory after large transient spikes.
		if len(rf.entries) == 0 && rf.peakLen > 16384 {
			rf.entries = make(map[[32]byte]int64, min(rf.maxEntries, 1024))
			rf.peakLen = 0
		}
	}

	if len(rf.entries) >= rf.maxEntries {
		return false
	}

	rf.entries[token] = expiry
	if expiry < rf.minExpiry {
		rf.minExpiry = expiry
	}
	if len(rf.entries) > rf.peakLen {
		rf.peakLen = len(rf.entries)
	}
	return true
}

func (rf *ReplayFilter) Len() int {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	return len(rf.entries)
}
