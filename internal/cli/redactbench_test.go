package cli

import (
	"strings"
	"testing"
)

// The B6-3 case: one long token-like value printed in many contexts. clip
// redacts the whole value before cutting it, so without memoization the cost
// is one full scan per context.
func BenchmarkClipLongRepeatedValue(b *testing.B) {
	value := "eyJhbGciOiJ4In0." + strings.Repeat("YQ", 10<<10) + ".sig"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if got := clip(value); got == "" {
			b.Fatal("empty")
		}
	}
}

// The same value without the memoization, which is what every context cost
// before: the difference between the two is the B6-3 fix.
func BenchmarkClipLongValueUncached(b *testing.B) {
	value := "eyJhbGciOiJ4In0." + strings.Repeat("YQ", 10<<10) + ".sig"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if got := clipUncached(value); got == "" {
			b.Fatal("empty")
		}
	}
}

// The B-3 case: a token behind eight decoy header starts, every value
// different, so nothing can be memoized.
func BenchmarkRedactWithDecoys(b *testing.B) {
	base := strings.Repeat("keyAlias/", 7) + "eyJhbGciOiJ4In0.YQ."
	vals := make([][]byte, 256)
	for i := range vals {
		vals[i] = []byte(base + strings.Repeat("x", i))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		redactTokenLike(vals[i%len(vals)])
	}
}
