package clientctl

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"veil22/pkg/mux"
	"veil22/pkg/stats"
)

const maxLogLines = 80

// LogRing keeps the latest N sanitized log lines in memory for GUI inspection.
type LogRing struct {
	mu    sync.Mutex
	lines []string
}

func (l *LogRing) Add(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) >= maxLogLines {
		copy(l.lines, l.lines[1:])
		l.lines[len(l.lines)-1] = line
		return
	}
	l.lines = append(l.lines, line)
}

func (l *LogRing) Snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.lines))
	copy(out, l.lines)
	return out
}

type Meta struct {
	Version         string `json:"version"`
	Mode            string `json:"mode"`
	Listen          string `json:"listen"`
	Server          string `json:"server"`
	SNI             string `json:"sni"`
	Fingerprint     string `json:"fingerprint"`
	Cipher          string `json:"cipher"`
	PQ              bool   `json:"pq"`
	PoolConnections int    `json:"pool_connections"`
	StreamWindowKB  int    `json:"stream_window_kb"`
	TunActive       bool   `json:"tun_active"`
}

type StatusResponse struct {
	Meta
	Running       bool     `json:"running"`
	UptimeSec     int64    `json:"uptime_sec"`
	Sessions      int      `json:"sessions"`
	ActiveStreams int      `json:"active_streams"`
	PingMs        int64    `json:"ping_ms"`
	TxBytes       uint64   `json:"tx_bytes"`
	RxBytes       uint64   `json:"rx_bytes"`
	TxRateBps     float64  `json:"tx_rate_bps"`
	RxRateBps     float64  `json:"rx_rate_bps"`
	ActiveConns   int64    `json:"active_conns"`
	TotalConns    uint64   `json:"total_conns"`
	Logs          []string `json:"logs,omitempty"`
}

// Server serves loopback-only JSON status & ping endpoints for native GUI frontends.
// Credentials/PSKs are NEVER exposed.
type Server struct {
	meta    Meta
	pool    *mux.Pool
	counter *stats.Counter
	logs    *LogRing
	token   string
	started time.Time
	onStop  func()
	httpSrv *http.Server
	ln      net.Listener
}

func Start(listenAddr, token string, meta Meta, pool *mux.Pool, counter *stats.Counter, logs *LogRing, onStop func()) (*Server, error) {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, err
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		meta:    meta,
		pool:    pool,
		counter: counter,
		logs:    logs,
		token:   token,
		started: time.Now(),
		onStop:  onStop,
		ln:      ln,
	}
	hm := http.NewServeMux()
	hm.HandleFunc("/status", s.auth(s.handleStatus))
	hm.HandleFunc("/ping", s.auth(s.handlePing))
	hm.HandleFunc("/stop", s.auth(s.handleStop))
	s.httpSrv = &http.Server{
		Handler:           hm,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() { _ = s.httpSrv.Serve(ln) }()
	return s, nil
}

func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	return s.ln.Close()
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.counter.Snapshot()
	resp := StatusResponse{
		Meta:          s.meta,
		Running:       true,
		UptimeSec:     int64(time.Since(s.started).Seconds()),
		Sessions:      s.pool.SessionCount(),
		ActiveStreams: s.pool.ActiveStreams(),
		PingMs:        s.pool.LastPingMs(),
		TxBytes:       snap.TxBytes,
		RxBytes:       snap.RxBytes,
		TxRateBps:     snap.TxRateBps,
		RxRateBps:     snap.RxRateBps,
		ActiveConns:   snap.ActiveConns,
		TotalConns:    snap.TotalConns,
	}
	if r.URL.Query().Get("logs") == "1" && s.logs != nil {
		resp.Logs = s.logs.Snapshot()
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	rtt, err := s.pool.PingNow(ctx)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	ms := rtt.Milliseconds()
	if ms == 0 && rtt > 0 {
		ms = 1
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ping_ms": ms})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	if s.onStop != nil {
		go s.onStop()
	}
}
