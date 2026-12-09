package router

import (
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Action represents a routing verdict for a connection or DNS query.
type Action uint8

const (
	ActionProxy  Action = 0
	ActionDirect Action = 1
	ActionReject Action = 2
)

func (a Action) String() string {
	switch a {
	case ActionDirect:
		return "direct"
	case ActionReject:
		return "reject"
	default:
		return "proxy"
	}
}

// Decision pairs an Action with the short rule tag that produced it (for UI inspector & testing).
type Decision struct {
	Action Action `json:"action_code"`
	Label  string `json:"action"`
	Rule   string `json:"rule"`
}

func makeDecision(a Action, rule string) Decision {
	return Decision{Action: a, Label: a.String(), Rule: rule}
}

// Options configures Bettbox-inspired split-routing toggles, direct DNS servers,
// and user-supplied Clash/Bettbox-compatible custom rules.
type Options struct {
	AppleCNDirect     bool     `json:"apple_cn_direct"`
	MicrosoftCNDirect bool     `json:"microsoft_cn_direct"`
	GamesCNDirect     bool     `json:"games_cn_direct"`
	SynologyDirect    bool     `json:"synology_direct"`
	BypassPrivate     bool     `json:"bypass_private"`
	BlockQUIC         bool     `json:"block_quic"`
	AdBlock           bool     `json:"adblock"`
	CustomRules       []string `json:"custom_rules,omitempty"`
	DirectDNS         []string `json:"direct_dns,omitempty"`
}

// DefaultOptions returns sensible split-routing defaults aligned with Bettbox managed.js
// while keeping QUIC and AdBlock opt-in at the library layer unless enabled by config/GUI.
func DefaultOptions() Options {
	return Options{
		AppleCNDirect:     true,
		MicrosoftCNDirect: true,
		GamesCNDirect:     true,
		SynologyDirect:    true,
		BypassPrivate:     true,
		BlockQUIC:         false,
		AdBlock:           false,
	}
}

type ruleKind uint8

const (
	ruleDomain ruleKind = iota + 1
	ruleDomainSuffix
	ruleDomainKeyword
	ruleIPCIDR
	ruleDstPort
)

type customRule struct {
	kind   ruleKind
	value  string
	prefix netip.Prefix
	port   uint16
	action Action
	tag    string
}

func parseActionToken(s string) (Action, bool) {
	t := strings.ToUpper(strings.TrimSpace(s))
	switch t {
	case "DIRECT", "直连", "直連", "PASS":
		return ActionDirect, true
	case "PROXY", "默认代理", "默認代理", "手动选择", "手動選擇", "自动选择", "自動選擇", "代理", "GLOBAL", "OUT":
		return ActionProxy, true
	case "REJECT", "REJECT-DROP", "BLOCK", "DROP", "拦截", "攔截", "拒绝", "拒絕":
		return ActionReject, true
	default:
		// Recognize regional proxy groups from Bettbox/Clash configs (e.g. 香港/日本/美国/新加坡/台湾/AI/YouTube)
		if t != "" && !strings.EqualFold(t, "NO-RESOLVE") {
			return ActionProxy, true
		}
		return ActionProxy, false
	}
}

// ParseCustomRules parses lines supporting:
//   - Clash/Bettbox syntax: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6, DST-PORT
//   - Optional YAML list prefixes (- 'DOMAIN-SUFFIX,foo.com,DIRECT' or - DOMAIN,bar.com,REJECT)
//   - Shorthand: "+.example.com" or "example.com" (defaults to DIRECT), "!example.com" (PROXY), "x:example.com" (REJECT)
func ParseCustomRules(lines []string) []customRule {
	out := make([]customRule, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// Strip inline comments outside quotes.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Skip YAML section header like "rules:".
		if strings.EqualFold(line, "rules:") || strings.EqualFold(line, "payload:") {
			continue
		}
		// Strip YAML list bullet "- " and surrounding quotes.
		if strings.HasPrefix(line, "- ") {
			line = strings.TrimSpace(line[2:])
		}
		line = strings.Trim(line, `"'`)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			kindStr := strings.ToUpper(strings.TrimSpace(parts[0]))
			val := strings.TrimSpace(parts[1])
			act := ActionDirect
			if len(parts) >= 3 {
				if parsed, ok := parseActionToken(parts[2]); ok {
					act = parsed
				}
			}
			switch kindStr {
			case "DOMAIN", "HOST":
				v := strings.ToLower(strings.TrimRight(val, "."))
				if v != "" {
					out = append(out, customRule{kind: ruleDomain, value: v, action: act, tag: "CUSTOM:DOMAIN"})
				}
				continue
			case "DOMAIN-SUFFIX", "HOST-SUFFIX":
				v := strings.ToLower(strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(val, "+."), "*."), "."), "."))
				if v != "" {
					out = append(out, customRule{kind: ruleDomainSuffix, value: v, action: act, tag: "CUSTOM:SUFFIX"})
				}
				continue
			case "DOMAIN-KEYWORD", "HOST-KEYWORD":
				v := strings.ToLower(val)
				if v != "" {
					out = append(out, customRule{kind: ruleDomainKeyword, value: v, action: act, tag: "CUSTOM:KEYWORD"})
				}
				continue
			case "IP-CIDR", "IP-CIDR6", "IP6-CIDR":
				if pfx, err := parsePrefixFlexible(val); err == nil {
					out = append(out, customRule{kind: ruleIPCIDR, prefix: pfx, action: act, tag: "CUSTOM:CIDR"})
				}
				continue
			case "DST-PORT":
				if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
					out = append(out, customRule{kind: ruleDstPort, port: uint16(p), action: act, tag: "CUSTOM:PORT"})
				}
				continue
			case "MATCH", "FINAL":
				// Ignore terminal fallback in custom rule overlay so built-in table remains active.
				continue
			}
			// 2-part shorthand: "example.com,PROXY" or "1.2.3.0/24,DIRECT"
			if len(parts) == 2 {
				if parsed, ok := parseActionToken(parts[1]); ok {
					if cr, ok2 := parseShorthandRule(parts[0], parsed); ok2 {
						out = append(out, cr)
					}
					continue
				}
			}
		}

		// Plain single-token shorthand.
		act := ActionDirect
		token := line
		if strings.HasPrefix(token, "!") {
			act = ActionProxy
			token = strings.TrimSpace(token[1:])
		} else if strings.HasPrefix(token, "proxy:") {
			act = ActionProxy
			token = strings.TrimSpace(token[len("proxy:"):])
		} else if strings.HasPrefix(token, "direct:") {
			act = ActionDirect
			token = strings.TrimSpace(token[len("direct:"):])
		} else if strings.HasPrefix(token, "reject:") {
			act = ActionReject
			token = strings.TrimSpace(token[len("reject:"):])
		} else if strings.HasPrefix(token, "x:") {
			act = ActionReject
			token = strings.TrimSpace(token[len("x:"):])
		}
		if cr, ok := parseShorthandRule(token, act); ok {
			out = append(out, cr)
		}
	}
	return out
}

func parseShorthandRule(raw string, act Action) (customRule, bool) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" {
		return customRule{}, false
	}
	if pfx, err := parsePrefixFlexible(s); err == nil {
		return customRule{kind: ruleIPCIDR, prefix: pfx, action: act, tag: "CUSTOM:CIDR"}, true
	}
	s = strings.ToLower(strings.TrimRight(s, "."))
	if strings.HasPrefix(s, "+.") || strings.HasPrefix(s, "*.") || strings.HasPrefix(s, ".") {
		s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "+."), "*."), ".")
		if s == "" {
			return customRule{}, false
		}
		return customRule{kind: ruleDomainSuffix, value: s, action: act, tag: "CUSTOM:SUFFIX"}, true
	}
	if strings.ContainsRune(s, '.') && !strings.ContainsAny(s, " \t/:") {
		return customRule{kind: ruleDomainSuffix, value: s, action: act, tag: "CUSTOM:SUFFIX"}, true
	}
	return customRule{}, false
}

func parsePrefixFlexible(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(ip, bits), nil
}

func (c customRule) matchDomain(host string) bool {
	switch c.kind {
	case ruleDomain:
		return host == c.value
	case ruleDomainSuffix:
		v := c.value
		return host == v || (len(host) > len(v) && host[len(host)-len(v)-1] == '.' && strings.HasSuffix(host, v))
	case ruleDomainKeyword:
		return strings.Contains(host, c.value)
	default:
		return false
	}
}

func (c customRule) matchIP(ip netip.Addr) bool {
	return c.kind == ruleIPCIDR && c.prefix.Contains(ip)
}

func (c customRule) matchPort(port uint16) bool {
	return c.kind == ruleDstPort && port > 0 && c.port == port
}

// LoadOptionsFile loads a JSON Options file OR a plain Clash/Bettbox rule list (.yaml/.list/.txt).
func LoadOptionsFile(path string) (Options, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return DefaultOptions(), err
	}
	trimmed := strings.TrimSpace(string(b))
	opts := DefaultOptions()
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(b, &opts); err != nil {
			return opts, err
		}
		return opts, nil
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		cleaned = append(cleaned, l)
	}
	opts.CustomRules = cleaned
	return opts, nil
}
