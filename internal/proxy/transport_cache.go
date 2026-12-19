package proxy

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lochgeo/gorp/internal/config"
)

// TransportCache owns http.Transports shared across handler generations
// (hot reloads) and across routes with identical transport-relevant
// configuration. App retains one cache for its lifetime: transports are
// reused when a reload does not change transport-relevant route config, and
// evicted (idle connections closed) only when their key disappears.
type TransportCache struct {
	mu         sync.Mutex
	transports map[string]*http.Transport
}

// NewTransportCache creates an empty transport cache.
func NewTransportCache() *TransportCache {
	return &TransportCache{transports: make(map[string]*http.Transport)}
}

func upstreamTimeoutOrDefault(rc config.RouteConfig) time.Duration {
	if rc.UpstreamTimeout.Duration <= 0 {
		return defaultUpstreamTimeout
	}
	return rc.UpstreamTimeout.Duration
}

func maxIdleConnsOrDefault(rc config.RouteConfig) int {
	if rc.MaxIdleConns <= 0 {
		return defaultMaxIdleConns
	}
	return rc.MaxIdleConns
}

func maxIdleConnsPerHostOrDefault(rc config.RouteConfig) int {
	if rc.MaxIdleConnsHost <= 0 {
		return defaultMaxIdlePerHost
	}
	return rc.MaxIdleConnsHost
}

// TransportKey identifies the shared *http.Transport for a route from its
// transport-relevant configuration: effective upstream URLs, response-header
// timeout, and connection pool sizes. Retry/cooldown settings live on the
// per-route routeTransport wrapper and deliberately do not affect the key.
func TransportKey(rc config.RouteConfig) string {
	return fmt.Sprintf("%s|%d|%d|%d|%d",
		strings.Join(rc.EffectiveUpstreams(), "\x00"),
		int64(upstreamTimeoutOrDefault(rc)),
		maxIdleConnsOrDefault(rc),
		maxIdleConnsPerHostOrDefault(rc),
		rc.MaxConnsPerHost,
	)
}

func (c *TransportCache) getOrCreate(key string, makeTransport func() *http.Transport) *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transports == nil {
		c.transports = make(map[string]*http.Transport)
	}
	if base, ok := c.transports[key]; ok {
		return base
	}
	base := makeTransport()
	c.transports[key] = base
	return base
}

// Snapshot returns the set of cache keys currently held.
func (c *TransportCache) Snapshot() map[string]struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make(map[string]struct{}, len(c.transports))
	for k := range c.transports {
		keys[k] = struct{}{}
	}
	return keys
}

// Retain evicts every cached transport whose key is not in want, closing its
// idle connections. Used both to drop transports from removed/changed routes
// after a successful reload and to roll back transports created by a failed
// state build (want = pre-build snapshot).
func (c *TransportCache) Retain(want map[string]struct{}) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, base := range c.transports {
		if _, ok := want[key]; !ok {
			base.CloseIdleConnections()
			delete(c.transports, key)
		}
	}
}
