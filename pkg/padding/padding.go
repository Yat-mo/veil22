package padding

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	vcrypto "veil22/pkg/crypto"
)

// CheckMark represents the "c" checkpoint token inside a padding rule:
// if no remaining application payload bytes exist at this point, stop
// emitting further dummy padding records for this write.
const CheckMark = -1

const (
	// DefaultScheme balances TLS-in-TLS fingerprint smoothing against low overhead.
	// Syntax is inspired by AnyTLS with BLAKE3 integrity digest and bidirectional support.
	DefaultScheme = `stop=8
0=120-380
1=140-460
2=320-520,c,420-960,c,420-960,c,420-960
3=160-420,c,520-1180
4=480-1120
5=480-1280
6=600-1360
7=600-1400`

	// StrictScheme provides heavier initial shaping for hostile DPI environments.
	StrictScheme = `stop=12
0=180-520
1=220-640,c,240-640
2=280-480,c,360-760,c,420-960,c,420-960,c,380-880
3=240-560,c,480-1100,c,360-840
4=400-1200,c,400-1000
5=480-1360
6=520-1400
7=520-1400
8=600-1480
9=600-1480
10=640-1520
11=640-1520`

	// LightScheme minimizes padding overhead (good for low-latency relay/IX links).
	LightScheme = `stop=4
0=32-160
1=96-280
2=320-720,c,480-1024
3=400-960`

	// OffScheme disables multi-packet padding (keeps minimal random switch padding).
	OffScheme = `stop=0
0=16-64`
)

type ruleItem struct {
	check bool
	min   int
	max   int
}

// Scheme is an immutable, parsed padding & record-splitting policy.
type Scheme struct {
	Raw    string
	Digest [16]byte
	Stop   uint32
	rules  map[uint32][]ruleItem
}

func Preset(name string) (*Scheme, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "default", "balanced":
		return Parse(DefaultScheme)
	case "strict", "heavy":
		return Parse(StrictScheme)
	case "light", "relay":
		return Parse(LightScheme)
	case "off", "none":
		return Parse(OffScheme)
	default:
		// Allow passing raw inline scheme directly.
		if strings.Contains(name, "stop=") {
			return Parse(name)
		}
		return nil, fmt.Errorf("unknown padding preset %q", name)
	}
}

func MustDefault() *Scheme {
	s, err := Parse(DefaultScheme)
	if err != nil {
		panic(err)
	}
	return s
}

func Parse(raw string) (*Scheme, error) {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	if raw == "" {
		return nil, fmt.Errorf("empty padding scheme")
	}
	s := &Scheme{
		Raw:   raw,
		rules: make(map[uint32][]ruleItem),
	}
	sum := vcrypto.Sum256([]byte(raw))
	copy(s.Digest[:], sum[:16])

	hasStop := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("malformed padding line %q", line)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "stop" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 256 {
				return nil, fmt.Errorf("invalid stop value %q", v)
			}
			s.Stop = uint32(n)
			hasStop = true
			continue
		}
		idx, err := strconv.Atoi(k)
		if err != nil || idx < 0 || idx > 255 {
			return nil, fmt.Errorf("invalid packet index %q", k)
		}
		var items []ruleItem
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == "c" {
				items = append(items, ruleItem{check: true})
				continue
			}
			loStr, hiStr, ok := strings.Cut(tok, "-")
			if !ok {
				return nil, fmt.Errorf("invalid range %q in line %q", tok, line)
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo < 0 || hi < 0 || hi > 16000 {
				return nil, fmt.Errorf("invalid range bounds %q", tok)
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			items = append(items, ruleItem{min: lo, max: hi})
		}
		if len(items) > 0 {
			s.rules[uint32(idx)] = items
		}
	}
	if !hasStop {
		return nil, fmt.Errorf("padding scheme missing stop=<N>")
	}
	return s, nil
}

// SwitchPaddingLen returns a cryptographically random padding length for pkt 0
// (ClientSwitch / ServerSwitch).
func (s *Scheme) SwitchPaddingLen() int {
	if s == nil {
		return RandRange(64, 256)
	}
	items := s.rules[0]
	for _, it := range items {
		if !it.check {
			return RandRange(it.min, it.max)
		}
	}
	return RandRange(64, 256)
}

// RecordSizes returns target outer record plaintext sizes (and CheckMark entries)
// for the given 1-based post-switch packet counter. Returns nil if no rule applies.
func (s *Scheme) RecordSizes(pkt uint32) []int {
	if s == nil || pkt >= s.Stop {
		return nil
	}
	items, ok := s.rules[pkt]
	if !ok {
		return nil
	}
	out := make([]int, 0, len(items))
	for _, it := range items {
		if it.check {
			out = append(out, CheckMark)
		} else if it.max > 0 {
			sz := RandRange(it.min, it.max)
			if sz > 0 {
				out = append(out, sz)
			}
		}
	}
	return out
}

// LooksLikeTLSHandshake reports whether b starts with an inner TLS handshake record
// (ClientHello = 0x01 or ServerHello = 0x02), enabling XTLS-Vision-style shaping
// even on reused long-lived multiplexed sessions past stop.
func LooksLikeTLSHandshake(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	if b[0] != 0x16 || b[1] != 0x03 || b[2] > 0x04 {
		return false
	}
	return b[5] == 0x01 || b[5] == 0x02
}

// SplitInnerTLSHandshake splits an inner TLS handshake payload into 2-3 randomized
// chunk lengths so a ~517B inner ClientHello never maps 1:1 to a single outer TLS record.
func SplitInnerTLSHandshake(total int) []int {
	if total < 96 {
		return []int{total}
	}
	parts := 2
	if total >= 320 && RandRange(0, 1) == 1 {
		parts = 3
	}
	out := make([]int, 0, parts)
	rem := total
	for i := 0; i < parts-1; i++ {
		minPart := 32
		maxPart := rem - (parts-1-i)*32
		if maxPart <= minPart {
			break
		}
		cut := RandRange(minPart, maxPart)
		out = append(out, cut)
		rem -= cut
	}
	if rem > 0 {
		out = append(out, rem)
	}
	return out
}

// RandRange returns a uniform integer in [minVal, maxVal] (inclusive) using crypto/rand.
func RandRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := uint64(maxVal - minVal + 1)
	// Rejection sampling to avoid modulo bias.
	limit := (^uint64(0) / span) * span
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return minVal
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v < limit {
			return minVal + int(v%span)
		}
	}
}
