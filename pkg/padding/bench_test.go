package padding

import "testing"

func BenchmarkRandRange(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = RandRange(11264, 16000)
	}
}

func BenchmarkRecordSizes(b *testing.B) {
	sc := MustDefault()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sc.RecordSizes(uint32(i % 8))
	}
}

func BenchmarkSplitInnerTLSHandshake(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = SplitInnerTLSHandshake(517)
	}
}
