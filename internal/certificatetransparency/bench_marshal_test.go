package certificatetransparency

import "testing"

func BenchmarkMarshalEntryFull(b *testing.B) {
	fx := buildFixtures(b)
	e := fx.parsedEntry
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.JSONNoCache()
	}
}

func BenchmarkMarshalEntryLite(b *testing.B) {
	fx := buildFixtures(b)
	e := fx.parsedEntry
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.JSONLiteNoCache()
	}
}
