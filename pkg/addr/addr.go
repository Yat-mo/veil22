package addr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	AtypIPv4   byte = 0x01
	AtypDomain byte = 0x03
	AtypIPv6   byte = 0x04
)

var (
	ErrInvalidAtyp   = errors.New("invalid SOCKS5 address type")
	ErrEmptyDomain   = errors.New("empty domain name")
	ErrDomainTooLong = errors.New("domain name exceeds 255 bytes")
	ErrTruncatedAddr = errors.New("truncated SOCKS5 address")
)

// Addr is a compact SOCKS5-compatible target address (RFC 1928 §5 / SIP022).
type Addr struct {
	IP     netip.Addr // valid for IPv4 / IPv6
	Domain string     // non-empty for Domain
	Port   uint16
}

func Parse(hostPort string) (Addr, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return Addr{}, err
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return Addr{}, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return Addr{IP: ip.Unmap(), Port: uint16(p)}, nil
	}
	if len(host) == 0 {
		return Addr{}, ErrEmptyDomain
	}
	if len(host) > 255 {
		return Addr{}, ErrDomainTooLong
	}
	return Addr{Domain: host, Port: uint16(p)}, nil
}

func FromUDPAddr(u *net.UDPAddr) Addr {
	if u == nil {
		return Addr{}
	}
	ip, _ := netip.AddrFromSlice(u.IP)
	var port uint16
	if u.Port >= 0 && u.Port <= 65535 {
		port = uint16(u.Port)
	}
	return Addr{IP: ip.Unmap(), Port: port}
}

func (a Addr) String() string {
	if a.Domain != "" {
		return net.JoinHostPort(a.Domain, strconv.Itoa(int(a.Port)))
	}
	if a.IP.IsValid() {
		return net.JoinHostPort(a.IP.String(), strconv.Itoa(int(a.Port)))
	}
	return fmt.Sprintf(":%d", a.Port)
}

func (a Addr) EncodedLen() int {
	if a.Domain != "" {
		return 1 + 1 + len(a.Domain) + 2
	}
	if a.IP.Unmap().Is4() {
		return 1 + 4 + 2
	}
	return 1 + 16 + 2
}

// AppendTo appends the wire-encoded SOCKS5 address to dst without allocating if cap permits.
func (a Addr) AppendTo(dst []byte) ([]byte, error) {
	if a.Domain != "" {
		if len(a.Domain) > 255 {
			return nil, ErrDomainTooLong
		}
		dst = append(dst, AtypDomain, byte(len(a.Domain)))
		dst = append(dst, a.Domain...)
		return binary.BigEndian.AppendUint16(dst, a.Port), nil
	}
	if !a.IP.IsValid() {
		return nil, ErrInvalidAtyp
	}
	ip := a.IP.Unmap()
	if ip.Is4() {
		b4 := ip.As4()
		dst = append(dst, AtypIPv4, b4[0], b4[1], b4[2], b4[3])
		return binary.BigEndian.AppendUint16(dst, a.Port), nil
	}
	b16 := ip.As16()
	dst = append(dst, AtypIPv6)
	dst = append(dst, b16[:]...)
	return binary.BigEndian.AppendUint16(dst, a.Port), nil
}

func (a Addr) Marshal() ([]byte, error) {
	return a.AppendTo(make([]byte, 0, a.EncodedLen()))
}

// Decode parses a SOCKS5 address from b and returns the address and consumed byte count.
func Decode(b []byte) (Addr, int, error) {
	if len(b) < 1 {
		return Addr{}, 0, ErrTruncatedAddr
	}
	switch b[0] {
	case AtypIPv4:
		if len(b) < 7 {
			return Addr{}, 0, ErrTruncatedAddr
		}
		var b4 [4]byte
		copy(b4[:], b[1:5])
		return Addr{
			IP:   netip.AddrFrom4(b4),
			Port: binary.BigEndian.Uint16(b[5:7]),
		}, 7, nil
	case AtypIPv6:
		if len(b) < 19 {
			return Addr{}, 0, ErrTruncatedAddr
		}
		var b16 [16]byte
		copy(b16[:], b[1:17])
		return Addr{
			IP:   netip.AddrFrom16(b16).Unmap(),
			Port: binary.BigEndian.Uint16(b[17:19]),
		}, 19, nil
	case AtypDomain:
		if len(b) < 2 {
			return Addr{}, 0, ErrTruncatedAddr
		}
		dLen := int(b[1])
		if dLen == 0 {
			return Addr{}, 0, ErrEmptyDomain
		}
		total := 2 + dLen + 2
		if len(b) < total {
			return Addr{}, 0, ErrTruncatedAddr
		}
		return Addr{
			Domain: string(b[2 : 2+dLen]),
			Port:   binary.BigEndian.Uint16(b[2+dLen : total]),
		}, total, nil
	default:
		return Addr{}, 0, fmt.Errorf("%w: 0x%02x", ErrInvalidAtyp, b[0])
	}
}

func ReadFrom(r io.Reader) (Addr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return Addr{}, err
	}
	switch atyp[0] {
	case AtypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Addr{}, err
		}
		var b4 [4]byte
		copy(b4[:], buf[:4])
		return Addr{IP: netip.AddrFrom4(b4), Port: binary.BigEndian.Uint16(buf[4:6])}, nil
	case AtypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Addr{}, err
		}
		var b16 [16]byte
		copy(b16[:], buf[:16])
		return Addr{IP: netip.AddrFrom16(b16).Unmap(), Port: binary.BigEndian.Uint16(buf[16:18])}, nil
	case AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return Addr{}, err
		}
		dLen := int(l[0])
		if dLen == 0 {
			return Addr{}, ErrEmptyDomain
		}
		var buf [257]byte
		if _, err := io.ReadFull(r, buf[:dLen+2]); err != nil {
			return Addr{}, err
		}
		return Addr{Domain: string(buf[:dLen]), Port: binary.BigEndian.Uint16(buf[dLen : dLen+2])}, nil
	default:
		return Addr{}, fmt.Errorf("%w: 0x%02x", ErrInvalidAtyp, atyp[0])
	}
}
