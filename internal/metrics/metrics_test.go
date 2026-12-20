package metrics

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lochgeo/gorp/internal/algset"
)

func TestMetricsExposition(t *testing.T) {
	m := New("test")
	m.ObserveRequest("/", "GET", 200, 10*time.Millisecond)
	m.IncAuthFailure("issuer", "PS256", "expired")
	m.ObserveJWKS("issuer", true, 8)
	m.IncUpstreamError("/")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`gorp_http_requests_total{method="GET",route="/",status="200"} 1`,
		`gorp_auth_failures_total{alg="PS256",issuer="issuer",reason="expired"} 1`,
		`gorp_jwks_cached_keys{issuer="issuer"} 8`,
		`gorp_jwks_refreshes_total{issuer="issuer",result="success"} 1`,
		`gorp_upstream_errors_total{route="/"} 1`,
		`gorp_build_info{version="test"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\n%s", want, body)
		}
	}

	m.ObserveJWKS("issuer", false, 0)
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `gorp_jwks_refreshes_total{issuer="issuer",result="error"} 1`) {
		t.Fatalf("error refresh metric missing:\n%s", rec.Body.String())
	}
}

func TestRouteMetricsExpositionMatchesConvenienceMethods(t *testing.T) {
	legacy := New("test")
	denied := New("test")
	route := denied.Route("/api")

	legacy.ObserveRequest("/api", "GET", 200, 10*time.Millisecond)
	route.ObserveRequest("GET", 200, 10*time.Millisecond)
	legacy.AddResponseBytes("/api", 123)
	route.AddResponseBytes(123)
	legacy.InflightInc("/api")
	route.InflightInc()
	legacy.InflightDec("/api")
	route.InflightDec()
	legacy.ObserveUpstream("/api", 5*time.Millisecond)
	route.ObserveUpstream(5 * time.Millisecond)
	legacy.IncUpstreamError("/api")
	route.IncUpstreamError()
	legacy.IncRejected("/api", "overloaded")
	route.IncRejected("overloaded")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	legacyRec := httptest.NewRecorder()
	legacy.Handler().ServeHTTP(legacyRec, req)

	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	routeRec := httptest.NewRecorder()
	denied.Handler().ServeHTTP(routeRec, req)

	// Compare only gorp_* series: the Go/process runtime collectors report
	// live values that legitimately differ between the two scrapes.
	gorpOnly := func(s string) string {
		var b strings.Builder
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, "gorp_") {
				b.WriteString(line + "\n")
			}
		}
		return b.String()
	}
	if gorpOnly(legacyRec.Body.String()) != gorpOnly(routeRec.Body.String()) {
		t.Fatalf("exposition mismatch:\nlegacy:\n%s\nroute:\n%s", legacyRec.Body.String(), routeRec.Body.String())
	}
}

func TestMetricLabelsBounded(t *testing.T) {
	m := New("test")
	route := m.Route("/api")
	knownMethods := []string{
		http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodHead, http.MethodOptions, http.MethodTrace,
	}
	arbitraryMethods := []string{"ARBITRARY-A", "ARBITRARY-B", "get", "BREW"}
	for _, method := range knownMethods {
		m.ObserveRequest("/api", method, 200, time.Millisecond)
		route.ObserveRequest(method, 200, time.Millisecond)
	}
	for _, method := range arbitraryMethods {
		m.ObserveRequest("/api", method, 200, time.Millisecond)
		route.ObserveRequest(method, 200, time.Millisecond)
	}
	for _, alg := range algset.Supported {
		m.IncAuthFailure("issuer", alg, "invalid_token")
	}
	unknownAlgs := []string{"EVIL-ALG-1", "EVIL-ALG-2", "RANDOM", "HS256", "none", "PS512", ""}
	for _, alg := range unknownAlgs {
		m.IncAuthFailure("issuer", alg, "unsupported_alg")
	}

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	for _, method := range knownMethods {
		want := fmt.Sprintf(`gorp_http_requests_total{method=%q,route="/api",status="200"} 2`, method)
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\n%s", want, body)
		}
	}
	wantOther := fmt.Sprintf(`gorp_http_requests_total{method="OTHER",route="/api",status="200"} %d`, len(arbitraryMethods)*2)
	if !strings.Contains(body, wantOther) {
		t.Fatalf("metrics output missing %q\n%s", wantOther, body)
	}
	for _, alg := range algset.Supported {
		want := fmt.Sprintf(`gorp_auth_failures_total{alg=%q,issuer="issuer",reason="invalid_token"} 1`, alg)
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\n%s", want, body)
		}
	}
	wantUnknownAlg := fmt.Sprintf(`gorp_auth_failures_total{alg="unknown",issuer="issuer",reason="unsupported_alg"} %d`, len(unknownAlgs))
	if !strings.Contains(body, wantUnknownAlg) {
		t.Fatalf("metrics output missing %q\n%s", wantUnknownAlg, body)
	}
	for _, method := range arbitraryMethods {
		if strings.Contains(body, fmt.Sprintf(`method=%q`, method)) {
			t.Fatalf("metrics output contains unbounded attacker method label %q:\n%s", method, body)
		}
	}
	for _, alg := range unknownAlgs {
		if strings.Contains(body, fmt.Sprintf(`alg=%q`, alg)) {
			t.Fatalf("metrics output contains unbounded attacker alg label %q:\n%s", alg, body)
		}
	}
}

func TestRuntimeCollectorsExposed(t *testing.T) {
	// Repeated construction must not panic with duplicate registrations.
	for i := 0; i < 3; i++ {
		m := New("test")
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("metrics status = %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"# TYPE go_goroutines gauge",
			"go_gc_duration_seconds",
			"process_resident_memory_bytes",
			"process_cpu_seconds_total",
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("metrics output missing %q (iteration %d)", want, i)
			}
		}
	}
}

func TestNilMetricsSafe(t *testing.T) {
	var m *Metrics
	m.ObserveRequest("/", "GET", 200, time.Millisecond)
	m.IncAuthFailure("issuer", "PS256", "expired")
	m.ObserveJWKS("issuer", true, 1)
	m.IncUpstreamError("/")
	r := m.Route("/")
	r.ObserveRequest("GET", 200, time.Millisecond)
	r.AddResponseBytes(10)
	r.InflightInc()
	r.InflightDec()
	r.IncRejected("overloaded")
	r.IncUpstreamError()
	r.ObserveUpstream(time.Millisecond)
	m.IncVerifiedCacheHit("issuer")
	m.IncVerifiedCacheMiss("issuer")
	m.IncVerifiedCacheEviction("issuer")
	m.SetVerifiedCacheSize(3, 1024)
}
