package auth

import (
	"context"
	"testing"

	"github.com/lochgeo/gorp/internal/algset"
)

func BenchmarkVerify(b *testing.B) {
	h := newTestHarness(b, nil, nil)
	ctx := context.Background()
	for _, alg := range algset.Supported {
		b.Run(alg, func(b *testing.B) {
			k := h.keys[alg]
			token := signToken(b, k, baseClaims(h.issuer()))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				id, err := h.verifier.Verify(ctx, token)
				if err != nil {
					b.Fatal(err)
				}
				if id == nil || id.Subject == "" {
					b.Fatal("invalid identity")
				}
			}
		})
	}
}
