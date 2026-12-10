package clientctl

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"veil22/pkg/addr"
	"veil22/pkg/mux"
	"veil22/pkg/router"
	"veil22/pkg/stats"
)

const maxLogLines = 120

// LogRing keeps the latest N sanitized log lines in a circular buffer for GUI inspection.
type LogRing struct {
	mu    sync.Mutex
	ring  [maxLogLines]string
	head  int
	count int
}

func (l *LogRing) Add(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.Contains(strings.ToLower(line), "veil22://") {
		return
	}
	l.mu.Lock()
	l.ring[l.head] = line
	l.head = (l.head + 1) % maxLogLines
	if l.count < maxLogLines {
		l.count++
	}
	l.mu.Unlock()
}

func (l *LogRing) Clear() {
	l.mu.Lock()
	clear(l.ring[:])
	l.head = 0
	l.count = 0
	l.mu.Unlock()
}

func (l *LogRing) Snapshot() []string {
	l.mu.Lock()
	out := make([]string, l.count)
	start := (l.head - l.count + maxLogLines) % maxLogLines
	for i := 0; i < l.count; i++ {
		out[i] = l.ring[(start+i)%maxLogLines]
	}
	l.mu.Unlock()
	return out
}

// readMemBytesLockFree reads live heap + stack footprint without runtime.ReadMemStats STW pause.
func readMemBytesLockFree() uint64 {
	samples := [3]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
	}
	metrics.Read(samples[:])
	var total uint64
	for _, s := range samples {
		if s.Value.Kind() == metrics.KindUint64 {
			total += s.Value.Uint64()
		}
	}
	return total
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
	Running         bool           `json:"running"`
	UptimeSec       int64          `json:"uptime_sec"`
	Sessions        int            `json:"sessions"`
	ActiveStreams   int            `json:"active_streams"`
	PingMs          int64          `json:"ping_ms"`
	TxBytes         uint64         `json:"tx_bytes"`
	RxBytes         uint64         `json:"rx_bytes"`
	TxRateBps       float64        `json:"tx_rate_bps"`
	RxRateBps       float64        `json:"rx_rate_bps"`
	ActiveConns     int64          `json:"active_conns"`
	TotalConns      uint64         `json:"total_conns"`
	RouteMode       string         `json:"route_mode"`
	DirectConns     uint64         `json:"direct_conns"`
	ProxyConns      uint64         `json:"proxy_conns"`
	RejectConns     uint64         `json:"reject_conns"`
	TCPConns        uint64         `json:"tcp_conns"`
	UDPConns        uint64         `json:"udp_conns"`
	MemBytes        uint64         `json:"mem_bytes"`
	CNIPv4Ranges    int            `json:"cn_ipv4_ranges"`
	CNIPv6Ranges    int            `json:"cn_ipv6_ranges"`
	CNDomainCount   int            `json:"cn_domain_count"`
	CustomRuleCount int            `json:"custom_rule_count"`
	RuleOptions     router.Options `json:"rule_options"`
	Logs            []string       `json:"logs,omitempty"`
}

type IPCheckResult struct {
	OK          bool   `json:"ok"`
	IP          string `json:"ip,omitempty"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	Org         string `json:"org,omitempty"`
	Source      string `json:"source,omitempty"`
	LatencyMs   int64  `json:"latency_ms,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Server serves loopback-only JSON control, routing, inspection & ping endpoints for native GUIs.
// Credentials/PSKs are NEVER exposed.
type Server struct {
	meta    Meta
	pool    *mux.Pool
	counter *stats.Counter
	router  *router.Router
	logs    *LogRing
	token   string
	started time.Time
	onStop  func()
	rulesMu sync.Mutex
	httpSrv *http.Server
	ln      net.Listener
}

func Start(listenAddr, token string, meta Meta, pool *mux.Pool, counter *stats.Counter, rt *router.Router, logs *LogRing, onStop func()) (*Server, error) {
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
		router:  rt,
		logs:    logs,
		token:   token,
		started: time.Now(),
		onStop:  onStop,
		ln:      ln,
	}
	hm := http.NewServeMux()
	hm.HandleFunc("/status", s.auth(s.handleStatus))
	hm.HandleFunc("/ping", s.auth(s.handlePing))
	hm.HandleFunc("/route", s.auth(s.handleRoute))
	hm.HandleFunc("/rules", s.auth(s.handleRules))
	hm.HandleFunc("/rules/test", s.auth(s.handleRuleTest))
	hm.HandleFunc("/connections", s.auth(s.handleConnections))
	hm.HandleFunc("/logs", s.auth(s.handleLogs))
	hm.HandleFunc("/check-ip", s.auth(s.handleCheckIP))
	hm.HandleFunc("/stop", s.auth(s.handleStop))
	s.httpSrv = &http.Server{
		Handler:           hm,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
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
		if r.Header.Get("Origin") != "" {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if s.token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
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
	directCnt, proxyCnt, rejectCnt, tcpCnt, udpCnt := s.router.CountsDetailed()
	v4Cnt, v6Cnt := router.TableStats()
	var sessions, activeStreams int
	var pingMs int64
	if s.pool != nil {
		sessions = s.pool.SessionCount()
		activeStreams = s.pool.ActiveStreams()
		pingMs = s.pool.LastPingMs()
	}
	resp := StatusResponse{
		Meta:            s.meta,
		Running:         true,
		UptimeSec:       int64(time.Since(s.started).Seconds()),
		Sessions:        sessions,
		ActiveStreams:   activeStreams,
		PingMs:          pingMs,
		TxBytes:         snap.TxBytes,
		RxBytes:         snap.RxBytes,
		TxRateBps:       snap.TxRateBps,
		RxRateBps:       snap.RxRateBps,
		ActiveConns:     snap.ActiveConns,
		TotalConns:      snap.TotalConns,
		RouteMode:       s.router.Mode().String(),
		DirectConns:     directCnt,
		ProxyConns:      proxyCnt,
		RejectConns:     rejectCnt,
		TCPConns:        tcpCnt,
		UDPConns:        udpCnt,
		MemBytes:        readMemBytesLockFree(),
		CNIPv4Ranges:    v4Cnt,
		CNIPv6Ranges:    v6Cnt,
		CNDomainCount:   router.DomainStats(),
		CustomRuleCount: s.router.CustomRuleCount(),
	}
	q := r.URL.Query()
	if q.Get("logs") == "1" && s.logs != nil {
		resp.Logs = s.logs.Snapshot()
	}
	enc := json.NewEncoder(w)
	if q.Get("compact") == "1" {
		// Shadow only the JSON key; preserve the public StatusResponse type
		// and the default /status schema used by older clients.
		_ = enc.Encode(struct {
			*StatusResponse
			OmitOptions *struct{} `json:"rule_options,omitempty"`
		}{StatusResponse: &resp})
		return
	}
	resp.RuleOptions = s.router.Options()
	_ = enc.Encode(resp)
}

func (s *Server) handleRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "route_mode": s.router.Mode().String()})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawMode := strings.TrimSpace(r.URL.Query().Get("mode"))
	if rawMode == "" && r.Body != nil {
		var body struct {
			Mode string `json:"mode"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
		rawMode = body.Mode
	}
	if rawMode == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "missing mode (global|rule|direct)"})
		return
	}
	m, err := router.ParseMode(rawMode)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if s.router != nil {
		s.router.SetMode(m)
	}
	if s.logs != nil {
		s.logs.Add(time.Now().Format("15:04:05") + " [route] switched to " + m.String())
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "route_mode": m.String()})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	v4Cnt, v6Cnt := router.TableStats()
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                true,
			"route_mode":        s.router.Mode().String(),
			"cn_ipv4_ranges":    v4Cnt,
			"cn_ipv6_ranges":    v6Cnt,
			"cn_domain_count":   router.DomainStats(),
			"custom_rule_count": s.router.CustomRuleCount(),
			"direct_dns":        s.router.DirectDNSServers(),
			"options":           s.router.Options(),
		})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.rulesMu.Lock()
	opts := s.router.Options()
	if err := json.Unmarshal(body, &opts); err != nil {
		s.rulesMu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if s.router != nil {
		s.router.SetOptions(opts)
	}
	s.rulesMu.Unlock()
	if s.logs != nil {
		s.logs.Add(time.Now().Format("15:04:05") + " [rules] reloaded (custom=" + strconv.Itoa(s.router.CustomRuleCount()) +
			" quic_block=" + strconv.FormatBool(opts.BlockQUIC) +
			" adblock=" + strconv.FormatBool(opts.AdBlock) + ")")
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                true,
		"custom_rule_count": s.router.CustomRuleCount(),
		"options":           s.router.Options(),
	})
}

func (s *Server) handleRuleTest(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("target"))
	if raw == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "missing target"})
		return
	}
	proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
	if proto != "udp" {
		proto = "tcp"
	}
	port := uint16(443)
	if ps := strings.TrimSpace(r.URL.Query().Get("port")); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 && n <= 65535 {
			port = uint16(n)
		}
	}
	host := raw
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
	}
	host = strings.SplitN(strings.SplitN(host, "/", 2)[0], "?", 2)[0]
	var target addr.Addr
	if _, _, err := net.SplitHostPort(host); err == nil {
		parsed, perr := addr.Parse(host)
		if perr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": perr.Error()})
			return
		}
		target = parsed
	} else {
		parsed, perr := addr.Parse(net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(int(port))))
		if perr != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": perr.Error()})
			return
		}
		target = parsed
	}
	dec := s.router.Decide(proto, target)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     true,
		"mode":   s.router.Mode().String(),
		"target": target.String(),
		"proto":  proto,
		"action": dec.Action.String(),
		"rule":   dec.Rule,
	})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.router.ClearConnections()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = -1
	}
	recs := s.router.RecentConnectionsLimit(limit)
	if recs == nil {
		recs = []router.ConnRecord{}
	}
	directCnt, proxyCnt, rejectCnt, tcpCnt, udpCnt := s.router.CountsDetailed()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"direct_conns": directCnt,
		"proxy_conns":  proxyCnt,
		"reject_conns": rejectCnt,
		"tcp_conns":    tcpCnt,
		"udp_conns":    udpCnt,
		"items":        recs,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete && s.logs != nil {
		s.logs.Clear()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		return
	}
	var lines []string
	if s.logs != nil {
		lines = s.logs.Snapshot()
	}
	if lines == nil {
		lines = []string{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "logs": lines})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if s.pool == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "pool unavailable"})
		return
	}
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

// handleCheckIP checks the active outbound IP through the local MixedServer listener
// using Bettbox's endpoint cascade (ip-api.com -> get.geojs.io -> ip.sb/cdn-cgi/trace).
func (s *Server) handleCheckIP(w http.ResponseWriter, r *http.Request) {
	proxyAddr := s.localProxyURL()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
	}
	if proxyAddr != nil {
		transport.Proxy = http.ProxyURL(proxyAddr)
	}
	defer transport.CloseIdleConnections()

	cli := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()

	// Source 1: ip-api.com (rich country/city/ISP in Chinese, matches Bettbox request.dart)
	if res, ok := probeIPAPI(ctx, cli, "http://ip-api.com/json/?lang=zh-CN"); ok {
		_ = json.NewEncoder(w).Encode(res)
		return
	}
	// Source 2: get.geojs.io (HTTPS fallback, matches Bettbox request.dart)
	if res, ok := probeGeoJS(ctx, cli, "https://get.geojs.io/v1/ip/geo.json"); ok {
		_ = json.NewEncoder(w).Encode(res)
		return
	}
	// Source 3: Cloudflare trace via ip.sb (matches Bettbox request.dart)
	if res, ok := probeCFTrace(ctx, cli, "https://ip.sb/cdn-cgi/trace"); ok {
		_ = json.NewEncoder(w).Encode(res)
		return
	}

	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(IPCheckResult{OK: false, Error: "檢測逾時或網路不可達"})
}

func (s *Server) localProxyURL() *url.URL {
	if s.meta.Listen == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(s.meta.Listen)
	if err != nil || port == "" {
		return nil
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	u, _ := url.Parse("http://" + net.JoinHostPort(host, port))
	return u
}

func fetchProbe(ctx context.Context, cli *http.Client, endpoint string, maxBytes int64) ([]byte, int64, bool) {
	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, false
	}
	req.Header.Set("User-Agent", "Veil22/1.2")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, 0, false
	}
	return raw, time.Since(t0).Milliseconds(), true
}

func probeIPAPI(ctx context.Context, cli *http.Client, endpoint string) (IPCheckResult, bool) {
	raw, ms, ok := fetchProbe(ctx, cli, endpoint, 32*1024)
	if !ok {
		return IPCheckResult{}, false
	}
	var payload struct {
		Status      string `json:"status"`
		Query       string `json:"query"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Query == "" || (payload.Status != "" && payload.Status != "success") {
		return IPCheckResult{}, false
	}
	org := payload.Org
	if org == "" {
		org = payload.ISP
	}
	return IPCheckResult{
		OK: true, IP: payload.Query, Country: payload.Country,
		CountryCode: strings.ToUpper(payload.CountryCode), City: payload.City,
		Org: org, Source: "ip-api", LatencyMs: ms,
	}, true
}

func probeGeoJS(ctx context.Context, cli *http.Client, endpoint string) (IPCheckResult, bool) {
	raw, ms, ok := fetchProbe(ctx, cli, endpoint, 32*1024)
	if !ok {
		return IPCheckResult{}, false
	}
	var payload struct {
		IP          string `json:"ip"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Org         string `json:"organization_name"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.IP == "" {
		return IPCheckResult{}, false
	}
	return IPCheckResult{
		OK: true, IP: payload.IP, Country: payload.Country,
		CountryCode: strings.ToUpper(payload.CountryCode), City: payload.City,
		Org: payload.Org, Source: "geojs", LatencyMs: ms,
	}, true
}

func probeCFTrace(ctx context.Context, cli *http.Client, endpoint string) (IPCheckResult, bool) {
	raw, ms, ok := fetchProbe(ctx, cli, endpoint, 8*1024)
	if !ok {
		return IPCheckResult{}, false
	}
	var ip, loc, colo string
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, has := strings.Cut(strings.TrimSpace(line), "=")
		if !has {
			continue
		}
		switch k {
		case "ip":
			ip = v
		case "loc":
			loc = strings.ToUpper(v)
		case "colo":
			colo = v
		}
	}
	if ip == "" {
		return IPCheckResult{}, false
	}
	return IPCheckResult{
		OK: true, IP: ip, Country: loc, CountryCode: loc,
		City: colo, Source: "ip.sb", LatencyMs: ms,
	}, true
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	if s.onStop != nil {
		go s.onStop()
	}
}
