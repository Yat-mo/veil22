package mux

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/padding"
	"veil22/pkg/stats"
	"veil22/pkg/transport"
)

type DialFunc func(ctx context.Context, currentScheme *padding.Scheme) (*transport.RecordConn, *padding.Scheme, error)

type PoolConfig struct {
	Dial                 DialFunc
	InitialScheme        *padding.Scheme
	PoolConnections      int // 1 = LIFO reuse (default); 2..8 = round-robin stripe across N sessions for max throughput
	MaxStreamsPerSession int
	MinIdleSessions      int
	StreamWindow         int // bytes per stream (default 8 MiB for high-BDP cross-border speed)
	IdleTimeout          time.Duration
	CheckInterval        time.Duration
	KeepaliveInterval    time.Duration
	InnerTLSShaping      bool
	BulkRecordJitter     bool
	SYNTimeout           time.Duration
	Stats                *stats.Counter
}

func (c *PoolConfig) defaults() {
	if c.InitialScheme == nil {
		c.InitialScheme = padding.MustDefault()
	}
	if c.PoolConnections <= 0 {
		c.PoolConnections = 1
	}
	if c.PoolConnections > 16 {
		c.PoolConnections = 16
	}
	if c.MaxStreamsPerSession <= 0 {
		c.MaxStreamsPerSession = 32
	}
	if c.StreamWindow <= 0 {
		c.StreamWindow = DefaultStreamWindow
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 90 * time.Second
	}
	if c.CheckInterval <= 0 {
		c.CheckInterval = 30 * time.Second
	}
	if c.SYNTimeout <= 0 {
		c.SYNTimeout = DefaultSYNTimeout
	}
}

// Pool manages a LIFO pool of multiplexed outer sessions (inspired by AnyTLS):
// it prefers reusing the newest healthy session, evicts the oldest idle sessions,
// keeps MinIdleSessions pre-warmed for 0-RTT feel, and propagates server-pushed
// padding scheme updates across all future sessions.
type Pool struct {
	cfg        PoolConfig
	scheme     atomic.Pointer[padding.Scheme]
	seq        atomic.Uint64
	rrCursor   atomic.Uint64
	lastPingMs atomic.Int64

	mu       sync.Mutex
	dialMu   sync.Mutex // coalesces concurrent initial dials (e.g. startup warmUp + first request)
	sessions []*Session
	closed   bool
	stopCh   chan struct{}
}

func NewPool(cfg PoolConfig) *Pool {
	cfg.defaults()
	p := &Pool{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	p.scheme.Store(cfg.InitialScheme)
	go p.maintenanceLoop()
	if cfg.MinIdleSessions > 0 {
		go p.warmUp()
	}
	return p
}

func (p *Pool) SessionCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sessions)
}

func (p *Pool) ActiveStreams() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := 0
	for _, s := range p.sessions {
		if !s.IsClosed() {
			total += s.ActiveStreams()
		}
	}
	return total
}

func (p *Pool) LastPingMs() int64 {
	return p.lastPingMs.Load()
}

// PingNow measures live tunnel RTT, dialing a fresh session if none is open yet.
func (p *Pool) PingNow(ctx context.Context) (time.Duration, error) {
	sess := p.pickSessionForPing()
	if sess == nil {
		p.dialMu.Lock()
		sess = p.pickSessionForPing()
		var err error
		if sess == nil {
			sess, err = p.dialSession(ctx)
		}
		p.dialMu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	rtt, err := sess.Ping(ctx)
	if err == nil {
		ms := rtt.Milliseconds()
		if ms == 0 && rtt > 0 {
			ms = 1
		}
		p.lastPingMs.Store(ms)
	}
	return rtt, err
}

func (p *Pool) pickSessionForPing() *Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *Session
	for _, s := range p.sessions {
		if !s.IsClosed() && (best == nil || s.PoolSeq() > best.PoolSeq()) {
			best = s
		}
	}
	return best
}

func (p *Pool) OpenTCP(ctx context.Context, target addr.Addr, earlyData []byte) (*Stream, error) {
	return p.open(ctx, ProtoTCP, target, earlyData)
}

func (p *Pool) OpenUDP(ctx context.Context, target addr.Addr) (*Stream, error) {
	return p.open(ctx, ProtoUDP, target, nil)
}

func shouldDropSessionOnOpenErr(err error) bool {
	if err == nil || errors.Is(err, ErrMaxStreams) || errors.Is(err, context.Canceled) {
		return false
	}
	var remoteErr *RemoteOpenError
	return !errors.As(err, &remoteErr)
}

func (p *Pool) open(ctx context.Context, proto byte, target addr.Addr, earlyData []byte) (*Stream, error) {
	// Try reusing an existing session (LIFO: highest PoolSeq first).
	if sess := p.pickSession(); sess != nil {
		st, err := sess.OpenStream(ctx, proto, target, earlyData)
		if err == nil {
			return st, nil
		}
		var remoteErr *RemoteOpenError
		if errors.As(err, &remoteErr) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		if shouldDropSessionOnOpenErr(err) && sess.ActiveStreams() == 0 {
			_ = sess.Close()
			p.removeSession(sess)
		}
	}

	// Coalesce concurrent cold-start dials so warmUp + first request share one session.
	p.dialMu.Lock()
	if sess := p.pickSession(); sess != nil {
		p.dialMu.Unlock()
		st, err := sess.OpenStream(ctx, proto, target, earlyData)
		if err == nil {
			return st, nil
		}
		var remoteErr *RemoteOpenError
		if errors.As(err, &remoteErr) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		if shouldDropSessionOnOpenErr(err) && sess.ActiveStreams() == 0 {
			_ = sess.Close()
			p.removeSession(sess)
		}
		p.dialMu.Lock()
	}
	sess, err := p.dialSession(ctx)
	p.dialMu.Unlock()
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream(ctx, proto, target, earlyData)
	if err != nil {
		if shouldDropSessionOnOpenErr(err) && sess.ActiveStreams() == 0 {
			_ = sess.Close()
			p.removeSession(sess)
		}
		return nil, err
	}
	return st, nil
}

func (p *Pool) pickSession() *Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.sessions) == 0 {
		return nil
	}
	// In-place dead compaction with zero allocations and tail pointer clearing.
	aliveN := 0
	for _, s := range p.sessions {
		if !s.IsClosed() {
			p.sessions[aliveN] = s
			aliveN++
		}
	}
	clear(p.sessions[aliveN:])
	p.sessions = p.sessions[:aliveN]
	if aliveN == 0 {
		return nil
	}
	maxSt := p.cfg.MaxStreamsPerSession
	if p.cfg.PoolConnections > 1 {
		if aliveN < p.cfg.PoolConnections {
			return nil
		}
		start := int(p.rrCursor.Add(1) % uint64(aliveN))
		var best *Session
		bestLoad := 0
		for i := 0; i < aliveN; i++ {
			cand := p.sessions[(start+i)%aliveN]
			load := cand.ActiveStreams()
			if load >= maxSt {
				continue
			}
			if best == nil || load < bestLoad {
				best = cand
				bestLoad = load
			}
		}
		return best
	}
	// Single-session LIFO reuse (prefer newest eligible session).
	var best *Session
	for _, s := range p.sessions {
		if s.ActiveStreams() < maxSt && (best == nil || s.PoolSeq() > best.PoolSeq()) {
			best = s
		}
	}
	return best
}

func (p *Pool) dialSession(ctx context.Context) (*Session, error) {
	cur := p.scheme.Load()
	rc, updated, err := p.cfg.Dial(ctx, cur)
	if err != nil {
		return nil, err
	}
	if updated != nil {
		p.scheme.Store(updated)
		cur = updated
	}
	var sessPtr atomic.Pointer[Session]
	sess := NewSession(rc, SessionOptions{
		IsClient:         true,
		PaddingScheme:    cur,
		InnerTLSShaping:  p.cfg.InnerTLSShaping,
		BulkRecordJitter: p.cfg.BulkRecordJitter,
		MaxStreams:       p.cfg.MaxStreamsPerSession,
		InitialWindow:    p.cfg.StreamWindow,
		SYNTimeout:       p.cfg.SYNTimeout,
		Stats:            p.cfg.Stats,
		OnPaddingUpdate: func(sc *padding.Scheme) {
			p.scheme.Store(sc)
		},
		OnClose: func() {
			if s := sessPtr.Load(); s != nil {
				p.removeSession(s)
			}
		},
	})
	sess.SetPoolSeq(p.seq.Add(1))
	sessPtr.Store(sess)

	p.mu.Lock()
	if p.closed || sess.IsClosed() {
		p.mu.Unlock()
		_ = sess.Close()
		return nil, ErrSessionClosed
	}
	p.sessions = append(p.sessions, sess)
	p.mu.Unlock()
	return sess, nil
}

func (p *Pool) removeSession(target *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, s := range p.sessions {
		if s == target {
			last := len(p.sessions) - 1
			copy(p.sessions[i:], p.sessions[i+1:])
			p.sessions[last] = nil
			p.sessions = p.sessions[:last]
			return
		}
	}
}

func (p *Pool) warmUp() {
	for i := 0; i < p.cfg.MinIdleSessions; i++ {
		p.dialMu.Lock()
		p.mu.Lock()
		closed := p.closed
		total := 0
		for _, s := range p.sessions {
			if !s.IsClosed() {
				total++
			}
		}
		p.mu.Unlock()
		if closed || total >= p.cfg.MinIdleSessions {
			p.dialMu.Unlock()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = p.dialSession(ctx)
		cancel()
		p.dialMu.Unlock()
	}
}

func (p *Pool) maintenanceLoop() {
	ticker := time.NewTicker(p.cfg.CheckInterval)
	defer ticker.Stop()

	var kaCh <-chan time.Time
	var kaTicker *time.Ticker
	if p.cfg.KeepaliveInterval > 0 {
		kaTicker = time.NewTicker(p.cfg.KeepaliveInterval)
		defer kaTicker.Stop()
		kaCh = kaTicker.C
	}

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.cleanupIdle()
		case <-kaCh:
			p.pingIdle()
		}
	}
}

func (p *Pool) cleanupIdle() {
	now := time.Now()
	p.mu.Lock()
	var idle []*Session
	alive := p.sessions[:0]
	for _, s := range p.sessions {
		if s.IsClosed() {
			continue
		}
		alive = append(alive, s)
		if s.ActiveStreams() == 0 {
			idle = append(idle, s)
		}
	}
	clear(p.sessions[len(alive):])
	p.sessions = alive

	// Sort newest -> oldest so we keep the newest MinIdleSessions and evict the oldest.
	sort.Slice(idle, func(i, j int) bool {
		return idle[i].PoolSeq() > idle[j].PoolSeq()
	})
	var evict []*Session
	for i, s := range idle {
		if i < p.cfg.MinIdleSessions {
			continue
		}
		if now.Sub(s.IdleSince()) >= p.cfg.IdleTimeout && s.ActiveStreams() == 0 {
			evict = append(evict, s)
			for k, cur := range p.sessions {
				if cur == s {
					last := len(p.sessions) - 1
					copy(p.sessions[k:], p.sessions[k+1:])
					p.sessions[last] = nil
					p.sessions = p.sessions[:last]
					break
				}
			}
		}
	}
	p.mu.Unlock()

	for _, s := range evict {
		_ = s.CloseGraceful()
	}
}

func (p *Pool) pingIdle() {
	p.mu.Lock()
	snapshot := append([]*Session(nil), p.sessions...)
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, s := range snapshot {
		if s.IsClosed() {
			continue
		}
		wg.Add(1)
		go func(sess *Session) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if rtt, err := sess.Ping(ctx); err != nil {
				_ = sess.Close()
				p.removeSession(sess)
			} else {
				ms := rtt.Milliseconds()
				if ms == 0 && rtt > 0 {
					ms = 1
				}
				p.lastPingMs.Store(ms)
			}
		}(s)
	}
	wg.Wait()
}

func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.stopCh)
	snapshot := append([]*Session(nil), p.sessions...)
	p.sessions = nil
	p.mu.Unlock()

	for _, s := range snapshot {
		_ = s.CloseGraceful()
	}
	return nil
}
