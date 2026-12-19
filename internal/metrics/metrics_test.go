package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
}
