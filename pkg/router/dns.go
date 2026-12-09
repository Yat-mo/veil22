package router

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var dnsBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

// ExtractDNSQueryName extracts the lowercased first question QNAME from a raw DNS query packet.
// Returns ("", false) for responses, empty questions, or malformed/looping packets.
func ExtractDNSQueryName(pkt []byte) (string, bool) {
	if len(pkt) < 12 {
		return "", false
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 != 0 { // QR=1 means response, not query
		return "", false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", false
	}
	name, _, ok := readDNSName(pkt, 12)
	if !ok || name == "" {
		return "", false
	}
	return strings.ToLower(name), true
}

// ExtractDNSAnswerIPs extracts A and AAAA addresses from a DNS response packet's answer section.
func ExtractDNSAnswerIPs(pkt []byte) []netip.Addr {
	if len(pkt) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 { // must be response
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 || anCount > 64 || qdCount > 16 {
		return nil
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return nil
		}
		off = next + 4 // QTYPE + QCLASS
	}
	var out []netip.Addr
	for i := 0; i < anCount; i++ {
		_, next, ok := readDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rType := binary.BigEndian.Uint16(pkt[next : next+2])
		rClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdStart := next + 10
		if rdStart+rdLen > len(pkt) {
			break
		}
		if rClass == 1 { // IN
			if rType == 1 && rdLen == 4 {
				var b4 [4]byte
				copy(b4[:], pkt[rdStart:rdStart+4])
				out = append(out, netip.AddrFrom4(b4))
			} else if rType == 28 && rdLen == 16 {
				var b16 [16]byte
				copy(b16[:], pkt[rdStart:rdStart+16])
				out = append(out, netip.AddrFrom16(b16).Unmap())
			}
		}
		off = rdStart + rdLen
	}
	return out
}

func readDNSName(pkt []byte, start int) (name string, nextOff int, ok bool) {
	if start >= len(pkt) {
		return "", 0, false
	}
	var sb strings.Builder
	off := start
	nextOff = -1
	jumps := 0
	for {
		if off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		if l == 0 {
			if nextOff < 0 {
				nextOff = off + 1
			}
			return sb.String(), nextOff, true
		}
		if l&0xC0 == 0xC0 { // RFC 1035 compression pointer
			if off+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[off+1])
			if ptr >= len(pkt) {
				return "", 0, false
			}
			if nextOff < 0 {
				nextOff = off + 2
			}
			off = ptr
			jumps++
			if jumps > 16 {
				return "", 0, false
			}
			continue
		}
		if l&0xC0 != 0 || l > 63 || off+1+l > len(pkt) {
			return "", 0, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		if sb.Len()+l > 255 {
			return "", 0, false
		}
		sb.Write(pkt[off+1 : off+1+l])
		off += 1 + l
	}
}

// BuildDNSNXDomain constructs a minimal NXDOMAIN (RCODE=3) reply for a rejected DNS query
// so browsers fail fast on AdBlock-matched domains instead of stalling for DNS timeouts.
func BuildDNSNXDomain(query []byte) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(query[2:4])
	if flags&0x8000 != 0 {
		return nil, false
	}
	qdCount := int(binary.BigEndian.Uint16(query[4:6]))
	if qdCount == 0 || qdCount > 8 {
		return nil, false
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, ok := readDNSName(query, off)
		if !ok || next+4 > len(query) {
			return nil, false
		}
		off = next + 4
	}
	resp := make([]byte, off)
	copy(resp, query[:off])
	// QR=1, preserve OPCODE+RD, RA=1, RCODE=3 (NXDOMAIN)
	rd := flags & 0x0100
	opcode := flags & 0x7800
	binary.BigEndian.PutUint16(resp[2:4], 0x8083|opcode|rd)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp, true
}

// QueryDirectDNS forwards a single raw DNS UDP query directly to the router's local/CN resolvers
// and caches any returned A/AAAA records as direct-routable for split-routing mode.
func (r *Router) QueryDirectDNS(ctx context.Context, query []byte) ([]byte, error) {
	return r.QueryDirectDNSOpts(ctx, query, true)
}

// QueryDirectDNSOpts forwards a raw DNS UDP query directly and optionally caches A/AAAA answers.
// Validates DNS response Transaction ID and QR=1 before returning or caching.
func (r *Router) QueryDirectDNSOpts(ctx context.Context, query []byte, cacheAnswers bool) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("truncated DNS query")
	}
	servers := r.DirectDNSServers()
	if len(servers) == 0 {
		return nil, errors.New("no direct DNS servers configured")
	}
	bp := dnsBufPool.Get().(*[]byte)
	defer dnsBufPool.Put(bp)
	buf := *bp

	var lastErr error
	for _, srv := range servers {
		d := net.Dialer{Timeout: 1800 * time.Millisecond}
		c, err := d.DialContext(ctx, "udp", srv)
		if err != nil {
			lastErr = err
			continue
		}
		deadline := time.Now().Add(2 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = c.SetDeadline(deadline)
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n < 12 || buf[0] != query[0] || buf[1] != query[1] || buf[2]&0x80 == 0 {
			lastErr = errors.New("invalid or mismatched DNS response")
			continue
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		if cacheAnswers {
			if ips := ExtractDNSAnswerIPs(resp); len(ips) > 0 {
				r.CacheDirectIPs(ips)
			}
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("direct DNS query failed")
	}
	return nil, lastErr
}
