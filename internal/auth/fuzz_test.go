package auth

import (
	"context"
	"testing"
	"time"
)

func FuzzVerifierVerify(f *testing.F) {
	h := newTestHarness(f, nil, nil)
	valid := signToken(f, h.keys["PS256"], baseClaims(h.issuer()))
	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.e30.c2ln")
	f.Add(valid)
	f.Add(tamperSignature(f, valid))
	f.Add(tamperPayload(f, valid))

	f.Fuzz(func(t *testing.T, token string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		id, err := h.verifier.Verify(ctx, token)
		if err == nil {
			if id == nil {
				t.Fatal("nil identity with nil error")
			}
			if id.Subject == "" || id.Issuer == "" || id.Algorithm == "" || id.KeyID == "" {
				t.Fatalf("incomplete identity: %+v", id)
			}
		}
	})
}
