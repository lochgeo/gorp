package app

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/lochgeo/gorp/internal/auth"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
	"github.com/lochgeo/gorp/internal/proxy"
)

// DeepCheckTimeout bounds the total wall-clock time spent fetching issuer
// JWKS documents during a deep configuration check. Per-issuer refresh_timeout
// values still bound each individual fetch.
const DeepCheckTimeout = 10 * time.Second

// IssuerCheck is the deep-check result for one configured issuer.
type IssuerCheck struct {
	Issuer         string   `json:"issuer"`
	JWKSURL        string   `json:"jwks_url"`
	OK             bool     `json:"ok"`
	KeyCount       int      `json:"key_count"`
	UsableKeyCount int      `json:"usable_key_count"`
	Kids           []string `json:"kids,omitempty"`
	UsableKids     []string `json:"usable_kids,omitempty"`
	Error          string   `json:"error,omitempty"`
}

// DeepCheckResult summarizes a deep configuration check across all issuers.
type DeepCheckResult struct {
	Issuers []IssuerCheck `json:"issuers"`
}

// DeepCheck performs the startup build without binding listeners or starting
// background loops: it fetches every issuer's JWKS (bounded by DeepCheckTimeout
// and each issuer's refresh_timeout), requires at least one usable key per
// issuer for that issuer's configured algorithms and the token RSA floor, and
// constructs the verifier and proxy handler. It returns per-issuer results even
// on failure, plus an error naming every failing issuer/build step.
func DeepCheck(cfg *config.Config, version, commit, buildDate string, logger *slog.Logger, m *metrics.Metrics) (*DeepCheckResult, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if m == nil {
		m = metrics.New(version)
	}
	specs := make([]auth.IssuerSpec, 0, len(cfg.Issuers))
	for _, iss := range cfg.Issuers {
		specs = append(specs, auth.IssuerSpec{
			Issuer:          iss.Issuer,
			JWKSURL:         iss.JWKSURL,
			RefreshInterval: iss.RefreshInterval.Duration,
			RefreshTimeout:  iss.RefreshTimeout.Duration,
			MaxKeyAge:       iss.MaxKeyAge.Duration,
		})
	}
	jwksOpts := auth.DefaultJWKSOptions()
	jwksOpts.MinRSABits = cfg.Token.EffectiveMinRSABits()
	source := &auth.HTTPJWKSSource{Client: auth.NewJWKSHTTPClient(15 * time.Second)}
	mgr := auth.NewJWKSManager(specs, source, jwksOpts, m)

	ctx, cancel := context.WithTimeout(context.Background(), DeepCheckTimeout)
	defer cancel()
	fetchErrs := mgr.Start(ctx)

	result := &DeepCheckResult{Issuers: make([]IssuerCheck, 0, len(cfg.Issuers))}
	var failures []string
	for _, iss := range cfg.Issuers {
		cache := mgr.IssuerCache(iss.Issuer)
		ic := IssuerCheck{
			Issuer:  iss.Issuer,
			JWKSURL: iss.JWKSURL,
		}
		if cache == nil {
			ic.Error = "issuer cache was not created"
		} else {
			status := cache.Status()
			ic.KeyCount = status.KeyCount
			ic.Kids = append([]string(nil), status.Kids...)
			sort.Strings(ic.Kids)

			reasons := make(map[string]struct{})
			for _, key := range cache.PreparedKeys() {
				if key.JWK.Use != "" && key.JWK.Use != "sig" {
					reasons["key_use_not_sig (key "+key.JWK.KeyID+" has use="+key.JWK.Use+")"] = struct{}{}
					continue
				}
				usable := false
				for _, alg := range iss.Algorithms {
					if key.JWK.Algorithm != "" && key.JWK.Algorithm != alg {
						reasons["key_algorithm_mismatch (key "+key.JWK.KeyID+" is "+key.JWK.Algorithm+")"] = struct{}{}
						continue
					}
					if keyErr := key.Validate(alg); keyErr != nil {
						reasons[keyErr.Reason+": "+keyErr.Message+" (key "+key.JWK.KeyID+", "+alg+")"] = struct{}{}
						continue
					}
					usable = true
					break
				}
				if usable {
					ic.UsableKids = append(ic.UsableKids, key.JWK.KeyID)
				}
			}
			ic.UsableKeyCount = len(ic.UsableKids)

			if fetchErr := fetchErrs[iss.Issuer]; fetchErr != nil {
				ic.Error = fetchErr.Error()
			} else if len(ic.UsableKids) == 0 {
				var b strings.Builder
				fmt.Fprintf(&b, "jwks for %s has no usable keys for configured algorithms [%s] (token.min_rsa_bits=%d)",
					iss.Issuer, strings.Join(iss.Algorithms, ", "), cfg.Token.EffectiveMinRSABits())
				if len(reasons) > 0 {
					items := make([]string, 0, len(reasons))
					for reason := range reasons {
						items = append(items, reason)
					}
					sort.Strings(items)
					b.WriteString("; ")
					b.WriteString(strings.Join(items, "; "))
				}
				ic.Error = b.String()
			}
			ic.OK = ic.Error == ""
		}
		if !ic.OK {
			failures = append(failures, fmt.Sprintf("issuer %q: %s", iss.Issuer, ic.Error))
		}
		result.Issuers = append(result.Issuers, ic)
	}

	if len(failures) == 0 {
		// Build the same verifier and proxy handler as startup to catch any
		// remaining state-construction errors. No listeners are bound and no
		// background JWKS refresh goroutine is started.
		verifier := auth.NewVerifier(cfg, mgr, time.Now, m)
		transports := proxy.NewTransportCache()
		handler, err := proxy.NewWithTransportCache(cfg, verifier, m, logger, transports)
		if err != nil {
			failures = append(failures, fmt.Sprintf("build runtime state: %v", err))
		} else if handler != nil {
			handler.CloseIdleConnections()
		}
	}
	if len(failures) > 0 {
		return result, fmt.Errorf("deep config check failed: %s", strings.Join(failures, "; "))
	}
	return result, nil
}
