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

func TestNilMetricsSafe(t *testing.T) {
	var m *Metrics
	m.ObserveRequest("/", "GET", 200, time.Millisecond)
	m.IncAuthFailure("issuer", "PS256", "expired")
	m.ObserveJWKS("issuer", true, 1)
	m.IncUpstreamError("/")
}
