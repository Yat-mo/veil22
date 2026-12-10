package mux

import (
	"bytes"
	"testing"
	"time"

	"veil22/pkg/addr"
)

// An empty destination is a no-op, not a wait for or consumption of an
// application datagram. Check ordinary reads on either side of that no-op.
func TestEmptyReadDoesNotConsumeOrWait(t *testing.T) {
	for _, proto := range []byte{ProtoTCP, ProtoUDP} {
		for size := 1; size <= 256; size++ {
			st := newStream(&Session{die: make(chan struct{})}, 1, proto, addr.Addr{}, 65536)
			_ = st.SetReadDeadline(time.Now().Add(-time.Second))
			payload := bytes.Repeat([]byte{byte(size)}, size)
			st.pushData(payload)
			for i := 0; i < 3; i++ {
				if n, err := st.Read(nil); n != 0 || err != nil {
					t.Fatalf("proto=%d queued empty read n=%d err=%v", proto, n, err)
				}
			}
			b := make([]byte, size)
			n, err := st.Read(b)
			if err != nil || n != size || !bytes.Equal(b, payload) {
				t.Fatalf("proto=%d size=%d: lost payload: n=%d err=%v", proto, size, n, err)
			}
			if n, err := st.Read(nil); n != 0 || err != nil {
				t.Fatalf("proto=%d empty stream n=%d err=%v", proto, n, err)
			}
		}
	}
}
