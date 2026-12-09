package padding

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestParseRejectsAmplification(t *testing.T) {
	many := strings.TrimSuffix(strings.Repeat("16000-16000,", 40), ",")
	if _, err := Parse("stop=2\n1=" + many); err == nil {
		t.Fatal("Parse accepted >32 rule items (padding amplification DoS)")
	}
}

func TestParseRejectsReversedOversizedRange(t *testing.T) {
	// Concrete counterexample: lo=99999 > 16000, hi=100 <= 16000 previously bypassed check then swapped.
	bad := []string{
		"stop=2\n0=99999-100",
		"stop=2\n1=16001-0",
		"stop=2\n1=0-16001",
		"stop=2\n1=-5-100",
		"stop=2\n1=100--5",
	}
	for _, raw := range bad {
		if sc, err := Parse(raw); err == nil {
			t.Fatalf("Parse(%q) unexpectedly succeeded: %+v", raw, sc)
		}
	}
	rng := rand.New(rand.NewPCG(7, 13))
	for i := 0; i < 500; i++ {
		lo := 16001 + rng.IntN(100000)
		hi := rng.IntN(16001)
		raw := fmt.Sprintf("stop=2\n1=%d-%d", lo, hi)
		if _, err := Parse(raw); err == nil {
			t.Fatalf("Parse(%q) accepted lo > 16000", raw)
		}
	}
}

func TestRandRangeFullIntBoundsNoPanic(t *testing.T) {
	pairs := [][2]int{
		{math.MinInt, math.MaxInt},
		{0, math.MaxInt},
		{math.MinInt, 0},
		{math.MinInt, math.MinInt + 1},
		{math.MaxInt - 1, math.MaxInt},
		{10, 10},
		{20, 10},
		{-50, -10},
	}
	for _, p := range pairs {
		v := RandRange(p[0], p[1])
		if p[1] <= p[0] {
			if v != p[0] {
				t.Fatalf("RandRange(%d,%d) = %d, want %d", p[0], p[1], v, p[0])
			}
		} else if v < p[0] || v > p[1] {
			t.Fatalf("RandRange(%d,%d) = %d out of bounds", p[0], p[1], v)
		}
	}
}

func TestSplitInnerTLSHandshakeConservesTotal(t *testing.T) {
	for total := 0; total <= 2048; total += 7 {
		parts := SplitInnerTLSHandshake(total)
		sum := 0
		for _, p := range parts {
			if total > 0 && p <= 0 {
				t.Fatalf("total=%d produced non-positive part %d", total, p)
			}
			sum += p
		}
		if sum != total {
			t.Fatalf("total=%d parts=%v sum=%d", total, parts, sum)
		}
	}
}
