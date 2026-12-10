package addr

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func FuzzMappedAddressWire(f *testing.F) {
	f.Add(uint32(0x7f000001), uint16(0))
	f.Add(uint32(0xcb0071c5), uint16(65535))
	f.Fuzz(func(t *testing.T, v uint32, port uint16) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		ip := netip.AddrFrom4(b)
		a := Addr{IP: netip.AddrFrom16(ip.As16()), Port: port}
		wire, err := a.Marshal()
		if err != nil || len(wire) != 7 || a.EncodedLen() != len(wire) {
			t.Fatalf("wire=%d declared=%d err=%v", len(wire), a.EncodedLen(), err)
		}
		r := bytes.NewReader(append(wire, 0xaa))
		got, err := ReadFrom(r)
		if err != nil || got != (Addr{IP: ip, Port: port}) || r.Len() != 1 {
			t.Fatalf("round trip/trailing bytes: %v, %v, %d", got, err, r.Len())
		}
	})
}

func TestUDPPortConversionProperty(t *testing.T) {
	for p := -2; p <= 65537; p++ {
		a := FromUDPAddr(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: p})
		want := uint16(0)
		if 0 <= p && p <= 65535 {
			want = uint16(p)
		}
		if a.Port != want {
			t.Fatalf("port %d became %d, expected %d", p, a.Port, want)
		}
	}
}
