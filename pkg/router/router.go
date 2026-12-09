package router

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/netip"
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

type rangeSpan struct {
	lo uint16
	hi uint16
}

const (
	domBitAdBlock uint8 = 1 << iota
	domBitForceProxy
	domBitLocal
	domBitAppleCN
	domBitMicrosoftCN
	domBitGamesCN
	domBitSynology
	domBitCN
)

var (
	tablesOnce     sync.Once
	cnV4           []v4Range
	cnV4Octet      [256]rangeSpan
	cnV6           []v6Range
	builtinDomains map[string]uint8
)

func loadTables() {
	tablesOnce.Do(func() {
		cnV4 = decodeV4(cnIPv4GZ)
		buildV4OctetIndex()
		cnV6 = decodeV6(cnIPv6GZ)
		builtinDomains = buildUnifiedDomainMap()
	})
}

func buildV4OctetIndex() {
	for i := range cnV4Octet {
		cnV4Octet[i] = rangeSpan{lo: uint16(len(cnV4)), hi: 0}
	}
	for idx, r := range cnV4 {
		oStart := r.start >> 24
		oEnd := r.end >> 24
		uIdx := uint16(idx)
		for o := oStart; o <= oEnd; o++ {
			if uIdx < cnV4Octet[o].lo {
				cnV4Octet[o].lo = uIdx
			}
			if uIdx+1 > cnV4Octet[o].hi {
				cnV4Octet[o].hi = uIdx + 1
			}
		}
	}
}

func buildUnifiedDomainMap() map[string]uint8 {
	total := len(adBlockDomains) + len(forceProxyDomains) + len(localDomainSuffixes) +
		len(appleCNDomains) + len(microsoftCNDomains) + len(gamesCNDomains) +
		len(synologyDomains) + len(cnDomainSuffixes)
	m := make(map[string]uint8, total)
	add := func(set map[string]struct{}, bit uint8) {
		for k := range set {
			m[k] |= bit
		}
	}
	add(adBlockDomains, domBitAdBlock)
	add(forceProxyDomains, domBitForceProxy)
	add(localDomainSuffixes, domBitLocal)
	add(appleCNDomains, domBitAppleCN)
	add(microsoftCNDomains, domBitMicrosoftCN)
	add(gamesCNDomains, domBitGamesCN)
	add(synologyDomains, domBitSynology)
	add(cnDomainSuffixes, domBitCN)
	return m
}

func gunzipVarintReader(gz []byte) (*bytes.Reader, uint64, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, 0, false
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, 0, false
	}
	r := bytes.NewReader(raw)
	cnt, err := binary.ReadUvarint(r)
	if err != nil || cnt == 0 || cnt > 1_000_000 {
		return nil, 0, false
	}
	return r, cnt, true
}

func decodeV4(gz []byte) []v4Range {
	r, cnt, ok := gunzipVarintReader(gz)
	if !ok {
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
		if delta > 0xffffffff || span > 0xffffffff || prev+delta > 0xffffffff {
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
	r, cnt, ok := gunzipVarintReader(gz)
	if !ok {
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
		if math.MaxUint64-prev < delta {
			break
		}
		s := prev + delta
		if math.MaxUint64-s < span {
			break
		}
		e := s + span
		out = append(out, v6Range{start: s, end: e})
		if e == math.MaxUint64 {
			break
		}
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

// IsPrivateIP returns true for LAN, loopback, link-local, CGNAT, multicast, or bogon IPs
// using direct bitmask checks (zero slice scan).
func IsPrivateIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		switch b[0] {
		case 0, 10, 127:
			return true
		case 100:
			return b[1]&0xC0 == 64 // 100.64.0.0/10
		case 169:
			return b[1] == 254 // 169.254.0.0/16
		case 172:
			return b[1]&0xF0 == 16 // 172.16.0.0/12
		case 192:
			return b[1] == 168 || (b[1] == 0 && (b[2] == 0 || b[2] == 2)) // 192.168/16, 192.0.0/24, 192.0.2/24
		case 198:
			return b[1]&0xFE == 18 // 198.18.0.0/15
		default:
			return b[0] >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
		}
	}
	b := ip.As16()
	if b[0] == 0xff || b[0]&0xfe == 0xfc || (b[0] == 0xfe && b[1]&0xc0 == 0x80) {
		return true // ff00::/8, fc00::/7, fe80::/10
	}
	// ::/128 and ::1/128
	return b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7]|b[8]|b[9]|b[10]|b[11]|b[12]|b[13]|b[14] == 0 && b[15] <= 1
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
		sp := cnV4Octet[b[0]]
		lo, hi := int(sp.lo), int(sp.hi)
		if lo >= hi {
			return false
		}
		v := binary.BigEndian.Uint32(b[:])
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if cnV4[mid].end < v {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo < int(sp.hi) && cnV4[lo].start <= v
	}
	b := ip.As16()
	v := binary.BigEndian.Uint64(b[:8])
	lo, hi := 0, len(cnV6)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cnV6[mid].end < v {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(cnV6) && cnV6[lo].start <= v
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

type rawConnRecord struct {
	id      uint64
	unixSec int64
	network string
	target  string
	action  Action
	rule    string
}

// customIndex pre-indexes compiled custom rules for O(1) lookup while preserving
// exact first-match rule precedence via minimum rule index.
type customIndex struct {
	rules     []customRule
	domainIdx map[string]int
	suffixIdx map[string]int
	portIdx   map[uint16]int
	keywords  []int
	v4MaskBit uint64
	v4Maps    [33]map[uint32]int
	v6Lens    []uint8
	v6Maps    map[uint8]map[netip.Prefix]int
}

func buildCustomIndex(rules []customRule) *customIndex {
	if len(rules) == 0 {
		return nil
	}
	ix := &customIndex{rules: rules}
	var v6Seen [129]bool
	for i, r := range rules {
		switch r.kind {
		case ruleDomain:
			if ix.domainIdx == nil {
				ix.domainIdx = make(map[string]int)
			}
			if _, exists := ix.domainIdx[r.value]; !exists {
				ix.domainIdx[r.value] = i
			}
		case ruleDomainSuffix:
			if ix.suffixIdx == nil {
				ix.suffixIdx = make(map[string]int)
			}
			if _, exists := ix.suffixIdx[r.value]; !exists {
				ix.suffixIdx[r.value] = i
			}
		case ruleDomainKeyword:
			ix.keywords = append(ix.keywords, i)
		case ruleDstPort:
			if ix.portIdx == nil {
				ix.portIdx = make(map[uint16]int)
			}
			if _, exists := ix.portIdx[r.port]; !exists {
				ix.portIdx[r.port] = i
			}
		case ruleIPCIDR:
			a := r.prefix.Addr()
			bl := r.prefix.Bits()
			if a.Is4() {
				b4 := a.As4()
				key := binary.BigEndian.Uint32(b4[:]) & v4BitMask(bl)
				if ix.v4Maps[bl] == nil {
					ix.v4Maps[bl] = make(map[uint32]int)
					ix.v4MaskBit |= uint64(1) << uint(bl)
				}
				if _, exists := ix.v4Maps[bl][key]; !exists {
					ix.v4Maps[bl][key] = i
				}
			} else if a.Is6() {
				u := uint8(bl)
				if ix.v6Maps == nil {
					ix.v6Maps = make(map[uint8]map[netip.Prefix]int)
				}
				if ix.v6Maps[u] == nil {
					ix.v6Maps[u] = make(map[netip.Prefix]int)
				}
				if !v6Seen[bl] {
					v6Seen[bl] = true
					ix.v6Lens = append(ix.v6Lens, u)
				}
				if _, exists := ix.v6Maps[u][r.prefix]; !exists {
					ix.v6Maps[u][r.prefix] = i
				}
			}
		}
	}
	return ix
}

func v4BitMask(bits int) uint32 {
	if bits <= 0 {
		return 0
	}
	if bits >= 32 {
		return 0xffffffff
	}
	return ^uint32(0) << uint(32-bits)
}

func (ix *customIndex) matchDomain(host string, port uint16) (Decision, bool) {
	if ix == nil {
		return Decision{}, false
	}
	best := len(ix.rules)
	if port > 0 && ix.portIdx != nil {
		if i, ok := ix.portIdx[port]; ok && i < best {
			best = i
		}
	}
	if ix.domainIdx != nil {
		if i, ok := ix.domainIdx[host]; ok && i < best {
			best = i
		}
	}
	if ix.suffixIdx != nil {
		cur := host
		for {
			if i, ok := ix.suffixIdx[cur]; ok && i < best {
				best = i
			}
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot+1 >= len(cur) {
				break
			}
			cur = cur[dot+1:]
		}
	}
	for _, i := range ix.keywords {
		if i >= best {
			break
		}
		if strings.Contains(host, ix.rules[i].value) {
			best = i
			break
		}
	}
	if best < len(ix.rules) {
		r := ix.rules[best]
		return makeDecision(r.action, r.tag), true
	}
	return Decision{}, false
}

func (ix *customIndex) matchIP(ip netip.Addr, port uint16) (Decision, bool) {
	if ix == nil {
		return Decision{}, false
	}
	best := len(ix.rules)
	if port > 0 && ix.portIdx != nil {
		if i, ok := ix.portIdx[port]; ok && i < best {
			best = i
		}
	}
	if ip.Is4() {
		if mb := ix.v4MaskBit; mb != 0 {
			b4 := ip.As4()
			v := binary.BigEndian.Uint32(b4[:])
			for mb != 0 {
				bl := bits.TrailingZeros64(mb)
				mb &= mb - 1
				if i, ok := ix.v4Maps[bl][v&v4BitMask(bl)]; ok && i < best {
					best = i
				}
			}
		}
	} else if len(ix.v6Lens) > 0 {
		for _, bl := range ix.v6Lens {
			pfx := netip.PrefixFrom(ip, int(bl)).Masked()
			if i, ok := ix.v6Maps[bl][pfx]; ok && i < best {
				best = i
			}
		}
	}
	if best < len(ix.rules) {
		r := ix.rules[best]
		return makeDecision(r.action, r.tag), true
	}
	return Decision{}, false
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

	optMu     sync.RWMutex
	opts      Options
	customIdx *customIndex
	directDNS []string

	cacheCount  atomic.Int32
	cacheMu     sync.RWMutex
	directIPExp map[netip.Addr]int64 // unix nano expiry

	recMu    sync.Mutex
	recRing  [maxRecentRecords]rawConnRecord
	recHead  int // next write slot
	recCount int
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
		directIPExp:  make(map[netip.Addr]int64, 128),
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
			h = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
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
	idx := buildCustomIndex(ParseCustomRules(copied.CustomRules))
	dnsList := buildDirectDNSList(copied.DirectDNS, r.bootstrapDNS)

	r.optMu.Lock()
	r.opts = copied
	r.customIdx = idx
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
	var n int
	if r.customIdx != nil {
		n = len(r.customIdx.rules)
	}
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
	rec := rawConnRecord{
		id:      r.nextRecID.Add(1),
		unixSec: time.Now().Unix(),
		network: network,
		target:  target,
		action:  d.Action,
		rule:    d.Rule,
	}
	r.recMu.Lock()
	r.recRing[r.recHead] = rec
	r.recHead = (r.recHead + 1) % maxRecentRecords
	if r.recCount < maxRecentRecords {
		r.recCount++
	}
	r.recMu.Unlock()
}

// RecentConnections returns recent routing events ordered newest-first.
func (r *Router) RecentConnections() []ConnRecord {
	if r == nil {
		return nil
	}
	r.recMu.Lock()
	n := r.recCount
	head := r.recHead
	var snap [maxRecentRecords]rawConnRecord
	for i := 0; i < n; i++ {
		idx := (head - 1 - i + maxRecentRecords) % maxRecentRecords
		snap[i] = r.recRing[idx]
	}
	r.recMu.Unlock()

	out := make([]ConnRecord, n)
	for i := 0; i < n; i++ {
		s := snap[i]
		out[i] = ConnRecord{
			ID:      s.id,
			Time:    time.Unix(s.unixSec, 0).Format("15:04:05"),
			Network: s.network,
			Target:  s.target,
			Action:  s.action.String(),
			Rule:    s.rule,
		}
	}
	return out
}

// ClearConnections clears the recent connection history ring.
func (r *Router) ClearConnections() {
	if r == nil {
		return
	}
	r.recMu.Lock()
	clear(r.recRing[:])
	r.recHead = 0
	r.recCount = 0
	r.recMu.Unlock()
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
	nowNano := time.Now().UnixNano()
	exp := nowNano + directCacheTTL.Nanoseconds()
	r.cacheMu.Lock()
	if len(r.directIPExp) >= directCacheMax {
		for k, t := range r.directIPExp {
			if nowNano >= t {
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
	r.cacheCount.Store(int32(len(r.directIPExp)))
	r.cacheMu.Unlock()
}

func (r *Router) isCachedDirectIP(ip netip.Addr) bool {
	if r.cacheCount.Load() == 0 {
		return false
	}
	r.cacheMu.RLock()
	exp, ok := r.directIPExp[ip]
	r.cacheMu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().UnixNano() < exp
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
	custom := r.customIdx
	r.optMu.RUnlock()

	if opts.BlockQUIC && network == "udp" && target.Port == 443 {
		return makeDecision(ActionReject, "QUIC-BLOCK")
	}
	if mode == ModeGlobal {
		return makeDecision(ActionProxy, "GLOBAL")
	}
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
	custom := r.customIdx
	r.optMu.RUnlock()
	return r.decideDomainWith(raw, 0, opts, custom)
}

func (r *Router) decideIPWith(ip netip.Addr, port uint16, opts Options, custom *customIndex) Decision {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return makeDecision(ActionProxy, "MATCH")
	}
	if dec, ok := custom.matchIP(ip, port); ok {
		return dec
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

// normalizeHost trims surrounding whitespace, optional IPv6 brackets, trailing dots,
// and lowercases ASCII without allocating in the common already-lowercase case.
func normalizeHost(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), ".")
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func (r *Router) decideDomainWith(raw string, port uint16, opts Options, custom *customIndex) Decision {
	host := normalizeHost(raw)
	if host == "" {
		return makeDecision(ActionProxy, "MATCH")
	}
	if (host[0] >= '0' && host[0] <= '9') || strings.IndexByte(host, ':') >= 0 {
		if ip, err := netip.ParseAddr(host); err == nil {
			return r.decideIPWith(ip, port, opts, custom)
		}
	}
	// 1. User custom rules first (exact precedence via indexed min rule index).
	if dec, ok := custom.matchDomain(host, port); ok {
		return dec
	}
	// 2. Single-label local hostnames (e.g. "localhost", "router", "nas").
	if opts.BypassPrivate && strings.IndexByte(host, '.') < 0 {
		return makeDecision(ActionDirect, "LOCAL-HOST")
	}
	// Single-pass lookup across all built-in domain category bitmasks.
	var mask uint8
	cur := host
	for {
		if bits, ok := builtinDomains[cur]; ok {
			mask |= bits
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	// 3. Optional conservative AdBlock.
	if opts.AdBlock && mask&domBitAdBlock != 0 {
		return makeDecision(ActionReject, "ADBLOCK")
	}
	// 4. Force-proxy exceptions checked before .cn and suffix rules (anti-送中 safety).
	if mask&domBitForceProxy != 0 {
		return makeDecision(ActionProxy, "FORCE-PROXY")
	}
	// 5. Local suffixes.
	if opts.BypassPrivate && mask&domBitLocal != 0 {
		return makeDecision(ActionDirect, "LOCAL-DOMAIN")
	}
	// 6. Bettbox-aligned toggleable direct service sets.
	if opts.AppleCNDirect && mask&domBitAppleCN != 0 {
		return makeDecision(ActionDirect, "APPLE-CN")
	}
	if opts.MicrosoftCNDirect && mask&domBitMicrosoftCN != 0 {
		return makeDecision(ActionDirect, "MICROSOFT-CN")
	}
	if opts.GamesCNDirect && mask&domBitGamesCN != 0 {
		return makeDecision(ActionDirect, "GAMES-CN")
	}
	if opts.SynologyDirect && mask&domBitSynology != 0 {
		return makeDecision(ActionDirect, "SYNOLOGY")
	}
	// 7. China TLDs (.cn / .中国 / .中國).
	if strings.HasSuffix(host, ".cn") ||
		strings.HasSuffix(host, ".xn--fiqs8s") ||
		strings.HasSuffix(host, ".xn--fiqz9s") {
		return makeDecision(ActionDirect, "CN-TLD")
	}
	// 8. Core Mainland China suffixes.
	if mask&domBitCN != 0 {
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
