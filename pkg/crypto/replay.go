package crypto

import (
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
// Callers MUST invoke CheckAndAdd ONLY AFTER AEAD authentication succeeds,
// preventing unauthenticated floods from filling the cache.
type ReplayFilter struct {
	mu         sync.Mutex
	window     time.Duration
	maxEntries int
	entries    map[[32]byte]int64 // token -> unix nano expiry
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
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[[32]byte]int64, 1024),
	}
}

// CheckAndAdd returns true if token has not been seen within the replay window
// and inserts it atomically. Returns false on replay or if the cache is full
// even after evicting expired entries (fail-closed).
func (rf *ReplayFilter) CheckAndAdd(token [32]byte, now time.Time) bool {
	nowNano := now.UnixNano()
	expiry := nowNano + rf.window.Nanoseconds()

	rf.mu.Lock()
	defer rf.mu.Unlock()

	if exp, exists := rf.entries[token]; exists && exp > nowNano {
		return false
	}

	// Amortized sweep every window/2 or when approaching capacity.
	if nowNano-rf.lastSweep >= rf.window.Nanoseconds()/2 || len(rf.entries) >= rf.maxEntries {
		for k, exp := range rf.entries {
			if exp <= nowNano {
				delete(rf.entries, k)
			}
		}
		rf.lastSweep = nowNano
	}

	if len(rf.entries) >= rf.maxEntries {
		return false
	}

	rf.entries[token] = expiry
	return true
}

func (rf *ReplayFilter) Len() int {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	return len(rf.entries)
}

// SlidingWindow implements a WireGuard / SIP022 §3.2.4 8128-packet replay window
// for unordered datagram protocols. Check does not mutate state so callers can
// verify AEAD tags before calling Add.
const (
	swBlockBitLog = 6
	swBlockBits   = 1 << swBlockBitLog
	swRingBlocks  = 1 << 7
	swBlockMask   = swRingBlocks - 1
	swBitMask     = swBlockBits - 1
	swWindowSize  = (swRingBlocks - 1) * swBlockBits
)

type SlidingWindow struct {
	initialized bool
	last        uint64
	ring        [swRingBlocks]uint64
}

func (w *SlidingWindow) Check(counter uint64) bool {
	if !w.initialized {
		return true
	}
	if counter > w.last {
		return true
	}
	if w.last-counter >= swWindowSize {
		return false
	}
	block := (counter >> swBlockBitLog) & swBlockMask
	bit := counter & swBitMask
	return (w.ring[block]>>bit)&1 == 0
}

func (w *SlidingWindow) Add(counter uint64) {
	if !w.initialized {
		w.initialized = true
		w.last = counter
		block := (counter >> swBlockBitLog) & swBlockMask
		w.ring[block] = 1 << (counter & swBitMask)
		return
	}
	block := counter >> swBlockBitLog
	if counter > w.last {
		lastBlock := w.last >> swBlockBitLog
		diff := block - lastBlock
		if diff > swRingBlocks {
			diff = swRingBlocks
		}
		for i := uint64(0); i < diff; i++ {
			lastBlock = (lastBlock + 1) & swBlockMask
			w.ring[lastBlock] = 0
		}
		w.last = counter
	}
	w.ring[block&swBlockMask] |= 1 << (counter & swBitMask)
}
