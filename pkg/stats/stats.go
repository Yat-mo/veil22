package stats

import (
	"sync"
	"sync/atomic"
	"time"
)

// Counter tracks real-time upload/download bytes and calculates smoothed per-second rates.
type Counter struct {
	txBytes atomic.Uint64
	rxBytes atomic.Uint64
	conns   atomic.Int64
	total   atomic.Uint64

	mu       sync.Mutex
	lastTime time.Time
	lastTx   uint64
	lastRx   uint64
	txRate   float64
	rxRate   float64
}

func New() *Counter {
	return &Counter{lastTime: time.Now()}
}

func (c *Counter) AddTx(n int) {
	if c != nil && n > 0 {
		c.txBytes.Add(uint64(n))
	}
}

func (c *Counter) AddRx(n int) {
	if c != nil && n > 0 {
		c.rxBytes.Add(uint64(n))
	}
}

func (c *Counter) ConnOpen() {
	if c != nil {
		c.conns.Add(1)
		c.total.Add(1)
	}
}

func (c *Counter) ConnClose() {
	if c != nil {
		c.conns.Add(-1)
	}
}

func (c *Counter) Reset() {
	if c == nil {
		return
	}
	c.txBytes.Store(0)
	c.rxBytes.Store(0)
	c.total.Store(0)
	c.mu.Lock()
	c.lastTime = time.Now()
	c.lastTx = 0
	c.lastRx = 0
	c.txRate = 0
	c.rxRate = 0
	c.mu.Unlock()
}

type Snapshot struct {
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytes     uint64  `json:"rx_bytes"`
	TxRateBps   float64 `json:"tx_rate_bps"`
	RxRateBps   float64 `json:"rx_rate_bps"`
	ActiveConns int64   `json:"active_conns"`
	TotalConns  uint64  `json:"total_conns"`
}

func (c *Counter) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	tx := c.txBytes.Load()
	rx := c.rxBytes.Load()
	now := time.Now()

	c.mu.Lock()
	dt := now.Sub(c.lastTime).Seconds()
	if dt >= 0.4 {
		c.txRate = float64(tx-c.lastTx) / dt
		c.rxRate = float64(rx-c.lastRx) / dt
		c.lastTx = tx
		c.lastRx = rx
		c.lastTime = now
	}
	snap := Snapshot{
		TxBytes:     tx,
		RxBytes:     rx,
		TxRateBps:   c.txRate,
		RxRateBps:   c.rxRate,
		ActiveConns: c.conns.Load(),
		TotalConns:  c.total.Load(),
	}
	c.mu.Unlock()
	return snap
}
