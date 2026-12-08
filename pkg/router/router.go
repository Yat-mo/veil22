package router

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"veil22/pkg/addr"
)

//go:embed cn_ipv4.bin.gz
var cnIPv4GZ []byte

//go:embed cn_ipv6.bin.gz
var cnIPv6GZ []byte

// Mode selects client traffic routing behavior (aligned with Bettbox: Rule / Global / Direct).
type Mode int32

const (
	// ModeGlobal routes all traffic and DNS queries through the encrypted proxy tunnel.
	ModeGlobal Mode = 0
	// ModeRule bypasses LAN/private addresses, Mainland China domains/IPs, and enabled CN service sets,
	// sending all overseas and unknown domains/IPs (plus non-CN DNS) through the proxy tunnel.
	ModeRule Mode = 1
	// ModeDirect routes all traffic and DNS directly without using the proxy tunnel.
	ModeDirect Mode = 2
)

func (m Mode) String() string {
	switch m {
	case ModeRule:
		return "rule"
	case ModeDirect:
		return "direct"
	default:
		return "global"
	}
}

// ParseMode parses a user/API route mode string ("global" | "rule" | "direct").
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "global", "all", "proxy":
		return ModeGlobal, nil
	case "rule", "split", "bypass-cn", "cn", "auto", "smart":
		return ModeRule, nil
	case "direct", "bypass", "off":
		return ModeDirect, nil
	default:
		return ModeGlobal, fmt.Errorf("invalid route mode %q (want global, rule, or direct)", s)
	}
}

type v4Range struct {
	start uint32
	end   uint32
}

type v6Range struct {
	start uint64 // top 64 bits
	end   uint64 // top 64 bits (inclusive)
}

var (
	tablesOnce sync.Once
	cnV4       []v4Range
	cnV6       []v6Range
)

func loadTables() {
	tablesOnce.Do(func() {
		cnV4 = decodeV4(cnIPv4GZ)
		cnV6 = decodeV6(cnIPv6GZ)
	})
}

func decodeV4(gz []byte) []v4Range {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil
	}
	r := bytes.NewReader(raw)
	cnt, err := binary.ReadUvarint(r)
	if err != nil || cnt == 0 || cnt > 1_000_000 {
		return nil
	}
	out := make([]v4Range, 0, cnt)
	var prev uint64
	for i := uint64(0); i < cnt; i++ {
		delta, err := binary.ReadUvarint(r)
		if err != nil {
			break
		}
		span, err := binary.ReadUvarint(r)
		if err != nil {
			break
		}
		s := prev + delta
		e := s + span
		if e > 0xffffffff {
			break
		}
		out = append(out, v4Range{start: uint32(s), end: uint32(e)})
		prev = e + 1
	}
	return out
}

func decodeV6(gz []byte) []v6Range {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil
	}
	r := bytes.NewReader(raw)
	cnt, err := binary.ReadUvarint(r)
	if err != nil || cnt == 0 || cnt > 1_000_000 {
		return nil
	}
	out := make([]v6Range, 0, cnt)
	var prev uint64
	for i := uint64(0); i < cnt; i++ {
		delta, err := binary.ReadUvarint(r)
		if err != nil {
			break
		}
		span, err := binary.ReadUvarint(r)
		if err != nil {
			break
		}
		s := prev + delta
		e := s + span
		out = append(out, v6Range{start: s, end: e})
		prev = e + 1
	}
	return out
}

// TableStats returns counts of embedded Mainland China IPv4/IPv6 ranges.
func TableStats() (ipv4Ranges, ipv6Ranges int) {
	loadTables()
	return len(cnV4), len(cnV6)
}

// DomainStats returns counts of built-in domain suffix entries (core CN + toggleable sets).
func DomainStats() int {
	return len(cnDomainSuffixes) + len(appleCNDomains) + len(microsoftCNDomains) + len(gamesCNDomains) + len(synologyDomains)
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),   // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking / fake-ip
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved / broadcast
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),  // ULA
	netip.MustParsePrefix("fe80::/10"), // link-local
	netip.MustParsePrefix("ff00::/8"),  // multicast
}

// IsPrivateIP returns true for LAN, loopback, link-local, CGNAT, multicast, or bogon IPs.
func IsPrivateIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	for _, p := range privatePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsChinaIP returns true if ip belongs to APNIC's Mainland China allocation tables.
func IsChinaIP(ip netip.Addr) bool {
	loadTables()
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		v := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(cnV4), func(k int) bool { return cnV4[k].end >= v })
		return i < len(cnV4) && cnV4[i].start <= v
	}
	b := ip.As16()
	hi := binary.BigEndian.Uint64(b[:8])
	i := sort.Search(len(cnV6), func(k int) bool { return cnV6[k].end >= hi })
	return i < len(cnV6) && cnV6[i].start <= hi
}

// DefaultDirectDNS lists low-latency Mainland China resolvers for Split-DNS of CN domains.
var DefaultDirectDNS = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
}

// overseasPublicDNS are excluded when picking direct CN resolvers from -dns bootstrap args.
var overseasPublicDNS = map[string]struct{}{
	"1.1.1.1": {}, "1.0.0.1": {},
	"8.8.8.8": {}, "8.8.4.4": {},
	"9.9.9.9": {}, "149.112.112.112": {},
}

const (
	directCacheMax   = 2048
	directCacheTTL   = 5 * time.Minute
	maxRecentRecords = 120
)

// ConnRecord stores a lightweight sanitized routing decision entry for the Connections UI.
type ConnRecord struct {
	ID      uint64 `json:"id"`
	Time    string `json:"time"`
	Network string `json:"network"` // tcp | udp | dns
	Target  string `json:"target"`
	Action  string `json:"action"` // proxy | direct | reject
	Rule    string `json:"rule"`
}

// Router makes thread-safe direct/proxy/reject routing decisions with live mode & rule hot-reload.
type Router struct {
	mode         atomic.Int32
	bootstrapDNS []string
	directConns  atomic.Uint64
	proxyConns   atomic.Uint64
	rejectConns  atomic.Uint64
	tcpConns     atomic.Uint64
	udpConns     atomic.Uint64
	nextRecID    atomic.Uint64

	optMu       sync.RWMutex
	opts        Options
	customRules []customRule
	directDNS   []string

	cacheMu     sync.RWMutex
	directIPExp map[netip.Addr]time.Time

	recMu   sync.Mutex
	records []ConnRecord
}

// New constructs a Router initialized to initialMode with optional local DNS servers
// used strictly for Split-DNS queries matching Mainland China / local domain suffixes.
func New(initialMode Mode, bootstrapDNS []string) *Router {
	return NewWithOptions(initialMode, bootstrapDNS, DefaultOptions())
}

// NewWithOptions constructs a Router with explicit split-routing options and custom rules.
func NewWithOptions(initialMode Mode, bootstrapDNS []string, opts Options) *Router {
	loadTables()
	r := &Router{
		bootstrapDNS: append([]string(nil), bootstrapDNS...),
		directIPExp:  make(map[netip.Addr]time.Time, 128),
		records:      make([]ConnRecord, 0, maxRecentRecords),
	}
	r.mode.Store(int32(initialMode))
	r.SetOptions(opts)
	return r
}

func buildDirectDNSList(userDNS, bootstrapDNS []string) []string {
	var out []string
	seen := make(map[string]struct{})
	addDNS := func(raw string, filterOverseas bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			h = raw
			p = "53"
		}
		if h == "" {
			return
		}
		if filterOverseas {
			if _, skip := overseasPublicDNS[h]; skip {
				return
			}
		}
		hp := net.JoinHostPort(h, p)
		if _, dup := seen[hp]; dup {
			return
		}
		seen[hp] = struct{}{}
		out = append(out, hp)
	}
	for _, s := range userDNS {
		addDNS(s, false)
	}
	for _, s := range bootstrapDNS {
		addDNS(s, true)
	}
	for _, s := range DefaultDirectDNS {
		addDNS(s, false)
	}
	return out
}

// SetOptions atomically replaces split-routing toggles, custom rules, and direct DNS servers.
func (r *Router) SetOptions(opts Options) {
	if r == nil {
		return
	}
	copied := opts
	if opts.CustomRules != nil {
		copied.CustomRules = append([]string(nil), opts.CustomRules...)
	}
	if opts.DirectDNS != nil {
		copied.DirectDNS = append([]string(nil), opts.DirectDNS...)
	}
	parsed := ParseCustomRules(copied.CustomRules)
	dnsList := buildDirectDNSList(copied.DirectDNS, r.bootstrapDNS)

	r.optMu.Lock()
	r.opts = copied
	r.customRules = parsed
	r.directDNS = dnsList
	r.optMu.Unlock()
}

// Options returns a snapshot copy of the current router options.
func (r *Router) Options() Options {
	if r == nil {
		return DefaultOptions()
	}
	r.optMu.RLock()
	o := r.opts
	if o.CustomRules != nil {
		o.CustomRules = append([]string(nil), o.CustomRules...)
	}
	if o.DirectDNS != nil {
		o.DirectDNS = append([]string(nil), o.DirectDNS...)
	}
	r.optMu.RUnlock()
	return o
}

// CustomRuleCount returns the number of active compiled custom rules.
func (r *Router) CustomRuleCount() int {
	if r == nil {
		return 0
	}
	r.optMu.RLock()
	n := len(r.customRules)
	r.optMu.RUnlock()
	return n
}

func (r *Router) Mode() Mode {
	if r == nil {
		return ModeGlobal
	}
	return Mode(r.mode.Load())
}

func (r *Router) SetMode(m Mode) {
	if r == nil {
		return
	}
	r.mode.Store(int32(m))
}

func (r *Router) DirectDNSServers() []string {
	if r == nil {
		return DefaultDirectDNS
	}
	r.optMu.RLock()
	list := r.directDNS
	r.optMu.RUnlock()
	if len(list) == 0 {
		return DefaultDirectDNS
	}
	return list
}

func (r *Router) RecordDirect() {
	if r != nil {
		r.directConns.Add(1)
	}
}

func (r *Router) RecordProxy() {
	if r != nil {
		r.proxyConns.Add(1)
	}
}

func (r *Router) RecordReject() {
	if r != nil {
		r.rejectConns.Add(1)
	}
}

// RecordEvent increments decision + protocol counters and appends a sanitized entry to the recent ring.
func (r *Router) RecordEvent(network, target string, d Decision) {
	if r == nil {
		return
	}
	switch d.Action {
	case ActionDirect:
		r.directConns.Add(1)
	case ActionReject:
		r.rejectConns.Add(1)
	default:
		r.proxyConns.Add(1)
	}
	switch network {
	case "tcp":
		r.tcpConns.Add(1)
	case "udp", "dns":
		r.udpConns.Add(1)
	}
	rec := ConnRecord{
		ID:      r.nextRecID.Add(1),
		Time:    time.Now().Format("15:04:05"),
		Network: network,
		Target:  target,
		Action:  d.Action.String(),
		Rule:    d.Rule,
	}
	r.recMu.Lock()
	if len(r.records) >= maxRecentRecords {
		copy(r.records, r.records[1:])
		r.records[len(r.records)-1] = rec
	} else {
		r.records = append(r.records, rec)
	}
	r.recMu.Unlock()
}

// RecentConnections returns recent routing events ordered newest-first.
func (r *Router) RecentConnections() []ConnRecord {
	if r == nil {
		return nil
	}
	r.recMu.Lock()
	n := len(r.records)
	out := make([]ConnRecord, n)
	for i := 0; i < n; i++ {
		out[i] = r.records[n-1-i]
	}
	r.recMu.Unlock()
	return out
}

// ClearConnections clears the recent connection history ring.
func (r *Router) ClearConnections() {
	if r == nil {
		return
	}
	r.recMu.Lock()
	r.records = r.records[:0]
	r.recMu.Unlock()
}

func (r *Router) Counts() (direct, proxy uint64) {
	if r == nil {
		return 0, 0
	}
	return r.directConns.Load(), r.proxyConns.Load()
}

// CountsDetailed returns direct, proxy, reject, tcp, and udp decision counters.
func (r *Router) CountsDetailed() (direct, proxy, reject, tcp, udp uint64) {
	if r == nil {
		return 0, 0, 0, 0, 0
	}
	return r.directConns.Load(), r.proxyConns.Load(), r.rejectConns.Load(), r.tcpConns.Load(), r.udpConns.Load()
}

// CacheDirectIPs records IPs answered by direct CN DNS for matched CN domains so
// freshly allocated CN CDN edges route directly during split-routing mode.
func (r *Router) CacheDirectIPs(ips []netip.Addr) {
	if r == nil || len(ips) == 0 {
		return
	}
	now := time.Now()
	exp := now.Add(directCacheTTL)
	r.cacheMu.Lock()
	if len(r.directIPExp) >= directCacheMax {
		for k, t := range r.directIPExp {
			if now.After(t) {
				delete(r.directIPExp, k)
			}
		}
		if len(r.directIPExp) >= directCacheMax {
			clear(r.directIPExp)
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() && !IsPrivateIP(ip) {
			r.directIPExp[ip] = exp
		}
	}
	r.cacheMu.Unlock()
}

func (r *Router) isCachedDirectIP(ip netip.Addr) bool {
	r.cacheMu.RLock()
	exp, ok := r.directIPExp[ip]
	r.cacheMu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().Before(exp)
}

// Decide evaluates the full routing verdict for target and network ("tcp" | "udp").
func (r *Router) Decide(network string, target addr.Addr) Decision {
	if r == nil {
		return makeDecision(ActionProxy, "GLOBAL")
	}
	mode := r.Mode()
	if mode == ModeDirect {
		return makeDecision(ActionDirect, "DIRECT")
	}

	r.optMu.RLock()
	opts := r.opts
	custom := r.customRules
	r.optMu.RUnlock()

	if opts.BlockQUIC && network == "udp" && target.Port == 443 {
		return makeDecision(ActionReject, "QUIC-BLOCK")
	}

	if mode == ModeGlobal {
		// In global mode, still honor explicit custom REJECT rules or adblock if configured?
		// Keep pure Bettbox/Clash Global semantics: proxy everything except optional QUIC drop.
		return makeDecision(ActionProxy, "GLOBAL")
	}

	// Rule mode (split routing)
	if target.Domain != "" {
		return r.decideDomainWith(target.Domain, target.Port, opts, custom)
	}
	return r.decideIPWith(target.IP, target.Port, opts, custom)
}

// DecideDomain evaluates the full routing verdict for a domain name (e.g. DNS split or rule test).
func (r *Router) DecideDomain(raw string) Decision {
	if r == nil {
		return makeDecision(ActionProxy, "GLOBAL")
	}
	mode := r.Mode()
	if mode == ModeDirect {
		return makeDecision(ActionDirect, "DIRECT")
	}
	if mode == ModeGlobal {
		return makeDecision(ActionProxy, "GLOBAL")
	}
	r.optMu.RLock()
	opts := r.opts
	custom := r.customRules
	r.optMu.RUnlock()
	return r.decideDomainWith(raw, 0, opts, custom)
}

func (r *Router) decideIPWith(ip netip.Addr, port uint16, opts Options, custom []customRule) Decision {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return makeDecision(ActionProxy, "MATCH")
	}
	// Custom rules take highest priority (just like Clash/Bettbox rules order).
	for _, cr := range custom {
		if cr.matchIP(ip) || cr.matchPort(port) {
			return makeDecision(cr.action, cr.tag)
		}
	}
	if opts.BypassPrivate && IsPrivateIP(ip) {
		return makeDecision(ActionDirect, "PRIVATE")
	}
	if IsChinaIP(ip) {
		return makeDecision(ActionDirect, "CN-IP")
	}
	if r.isCachedDirectIP(ip) {
		return makeDecision(ActionDirect, "DNS-CACHE")
	}
	return makeDecision(ActionProxy, "MATCH")
}

func (r *Router) decideDomainWith(raw string, port uint16, opts Options, custom []customRule) Decision {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" {
		return makeDecision(ActionProxy, "MATCH")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return r.decideIPWith(ip, port, opts, custom)
	}
	// 1. User custom rules first (override everything).
	for _, cr := range custom {
		if cr.matchDomain(host) || cr.matchPort(port) {
			return makeDecision(cr.action, cr.tag)
		}
	}
	// 2. Single-label local hostnames (e.g. "localhost", "router", "nas").
	if opts.BypassPrivate && !strings.ContainsRune(host, '.') {
		return makeDecision(ActionDirect, "LOCAL-HOST")
	}
	// 3. Optional conservative AdBlock.
	if opts.AdBlock && matchSuffixSet(host, adBlockDomains) {
		return makeDecision(ActionReject, "ADBLOCK")
	}
	// 4. Force-proxy exceptions checked before .cn and suffix rules (anti-送中 safety).
	if matchSuffixSet(host, forceProxyDomains) {
		return makeDecision(ActionProxy, "FORCE-PROXY")
	}
	// 5. Local suffixes.
	if opts.BypassPrivate && matchSuffixSet(host, localDomainSuffixes) {
		return makeDecision(ActionDirect, "LOCAL-DOMAIN")
	}
	// 6. Bettbox-aligned toggleable direct service sets.
	if opts.AppleCNDirect && matchSuffixSet(host, appleCNDomains) {
		return makeDecision(ActionDirect, "APPLE-CN")
	}
	if opts.MicrosoftCNDirect && matchSuffixSet(host, microsoftCNDomains) {
		return makeDecision(ActionDirect, "MICROSOFT-CN")
	}
	if opts.GamesCNDirect && matchSuffixSet(host, gamesCNDomains) {
		return makeDecision(ActionDirect, "GAMES-CN")
	}
	if opts.SynologyDirect && matchSuffixSet(host, synologyDomains) {
		return makeDecision(ActionDirect, "SYNOLOGY")
	}
	// 7. China TLDs (.cn / .中国 / .中國).
	if strings.HasSuffix(host, ".cn") ||
		strings.HasSuffix(host, ".xn--fiqs8s") ||
		strings.HasSuffix(host, ".xn--fiqz9s") {
		return makeDecision(ActionDirect, "CN-TLD")
	}
	// 8. Core Mainland China suffixes.
	if matchSuffixSet(host, cnDomainSuffixes) {
		return makeDecision(ActionDirect, "CN-DOMAIN")
	}
	return makeDecision(ActionProxy, "MATCH")
}

// ShouldDirect reports whether target should connect directly (true) or via proxy (false).
func (r *Router) ShouldDirect(target addr.Addr) bool {
	return r.Decide("tcp", target).Action == ActionDirect
}

// ShouldDirectIP checks private/LAN ranges, embedded APNIC CN ranges, and recent CN DNS cache.
func (r *Router) ShouldDirectIP(ip netip.Addr) bool {
	return r.Decide("tcp", addr.Addr{IP: ip}).Action == ActionDirect
}

// ShouldDirectDomain reports whether domain routes directly under current mode and options.
func (r *Router) ShouldDirectDomain(raw string) bool {
	return r.DecideDomain(raw).Action == ActionDirect
}

func matchSuffixSet(host string, set map[string]struct{}) bool {
	cur := host
	for {
		if _, ok := set[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			return false
		}
		cur = cur[dot+1:]
	}
}
