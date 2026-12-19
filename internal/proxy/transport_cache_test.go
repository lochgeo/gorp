package proxy

import (
	"net/http"
	"testing"

	"github.com/lochgeo/gorp/internal/config"
)

func TestTransportCacheKeyAndReuse(t *testing.T) {
	cache := NewTransportCache()
	creations := 0
	makeTransport := func() *http.Transport {
		creations++
		return http.DefaultTransport.(*http.Transport).Clone()
	}

	rc := config.RouteConfig{Upstreams: []string{"http://127.0.0.1:9002"}, MaxIdleConns: 10}
	key := TransportKey(rc)
	first := cache.getOrCreate(key, makeTransport)

	// Retry/cooldown are wrapper-level settings and must not affect sharing.
	rcWrapperOnly := rc
	rcWrapperOnly.Retries = 3
	if TransportKey(rcWrapperOnly) != key {
		t.Fatal("retry/cooldown changes must not change the transport key")
	}
	if again := cache.getOrCreate(TransportKey(rcWrapperOnly), makeTransport); again != first {
		t.Fatal("same transport key should reuse the same *http.Transport")
	}
	if creations != 1 {
		t.Fatalf("transports created = %d, want 1", creations)
	}

	rcPool := rc
	rcPool.MaxIdleConns = 11
	if TransportKey(rcPool) == key {
		t.Fatal("pool size change must change the transport key")
	}
	rcURL := rc
	rcURL.Upstreams = []string{"http://127.0.0.1:9003"}
	if TransportKey(rcURL) == key {
		t.Fatal("upstream change must change the transport key")
	}

	_ = cache.getOrCreate(TransportKey(rcPool), makeTransport)
	_ = cache.getOrCreate(TransportKey(rcURL), makeTransport)
	if got := len(cache.Snapshot()); got != 3 {
		t.Fatalf("cache size = %d, want 3", got)
	}

	cache.Retain(map[string]struct{}{key: {}})
	snap := cache.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("cache size after Retain = %d, want 1 (%v)", len(snap), snap)
	}
	if _, ok := snap[key]; !ok {
		t.Fatalf("retained key missing after Retain: %v", snap)
	}
}

func TestNewWithTransportCacheSharesTransports(t *testing.T) {
	cfg := &config.Config{Routes: []config.RouteConfig{
		{Path: "/a", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)},
		{Path: "/b", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false)},
		{Path: "/c", Upstream: "http://127.0.0.1:9002", Auth: boolPtr(false), MaxIdleConns: 7},
	}}
	h, err := NewWithTransportCache(cfg, &stubVerifier{}, nil, nil, NewTransportCache())
	if err != nil {
		t.Fatal(err)
	}
	if h.routes[0].transport.base != h.routes[1].transport.base {
		t.Fatal("routes with identical transport config should share one *http.Transport")
	}
	if h.routes[0].transport.base == h.routes[2].transport.base {
		t.Fatal("route with different pool size must not share the transport")
	}
	for i := range h.routes {
		if !h.routes[i].transport.baseShared {
			t.Fatalf("route %d transport should be cache-owned (shared)", i)
		}
	}

	plain, err := New(cfg, &stubVerifier{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plain.routes[0].transport.base == plain.routes[1].transport.base {
		t.Fatal("New without cache should give each route its own transport")
	}
	if plain.routes[0].transport.baseShared {
		t.Fatal("New without cache should mark transports unshared")
	}
}
