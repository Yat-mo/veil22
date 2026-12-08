package padding

import "testing"

func TestPresetsAndInvariants(t *testing.T) {
	for _, name := range []string{"default", "strict", "light", "off"} {
		sc, err := Preset(name)
		if err != nil {
			t.Fatalf("preset %s: %v", name, err)
		}
		sw := sc.SwitchPaddingLen()
		if sw < 0 || sw > 16000 {
			t.Fatalf("preset %s: bad switch pad %d", name, sw)
		}
	}

	sc := MustDefault()
	for i := 0; i < 200; i++ {
		v := RandRange(10, 15)
		if v < 10 || v > 15 {
			t.Fatalf("RandRange out of bounds: %d", v)
		}
	}
	if sizes := sc.RecordSizes(sc.Stop); sizes != nil {
		t.Fatalf("expected nil at stop=%d, got %v", sc.Stop, sizes)
	}
}

func TestInnerTLSShaping(t *testing.T) {
	ch := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00}
	if !LooksLikeTLSHandshake(ch) {
		t.Fatal("expected ClientHello match")
	}
	httpReq := []byte("GET / HTTP/1.1\r\n")
	if LooksLikeTLSHandshake(httpReq) {
		t.Fatal("false positive on HTTP")
	}
	for _, total := range []int{50, 128, 517, 1400} {
		for trial := 0; trial < 20; trial++ {
			parts := SplitInnerTLSHandshake(total)
			sum := 0
			for _, p := range parts {
				if p <= 0 {
					t.Fatalf("non-positive part %d", p)
				}
				sum += p
			}
			if sum != total {
				t.Fatalf("split sum %d != %d", sum, total)
			}
		}
	}
}
