package proxy

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultRateLimiterMaxEntries    = 65536
	defaultRateLimiterIdleTTL       = 10 * time.Minute
	defaultRateLimiterSweepInterval = time.Minute
)

type ipRateLimiter struct {
	mu            sync.Mutex
	ratePerSecond float64
	burst         float64
	maxEntries    int
	idleTTL       time.Duration
	sweepInterval time.Duration
	now           func() time.Time
	entries       map[string]*tokenBucket
	lastSweep     time.Time
}

type tokenBucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

func newIPRateLimiter(ratePerSecond, burst float64, maxEntries int, now func() time.Time) *ipRateLimiter {
	if maxEntries <= 0 {
		maxEntries = defaultRateLimiterMaxEntries
	}
	if now == nil {
		now = time.Now
	}
	return &ipRateLimiter{
		ratePerSecond: ratePerSecond,
		burst:         burst,
		maxEntries:    maxEntries,
		idleTTL:       defaultRateLimiterIdleTTL,
		sweepInterval: defaultRateLimiterSweepInterval,
		now:           now,
		entries:       make(map[string]*tokenBucket),
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if l.lastSweep.IsZero() {
		l.lastSweep = now
	} else if l.sweepInterval > 0 && now.Sub(l.lastSweep) >= l.sweepInterval {
		l.sweepLocked(now)
	}

	b, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= l.maxEntries {
			l.evictOldestLocked()
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.entries[ip] = b
	}

	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.ratePerSecond
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.last = now
	b.lastSeen = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

func (l *ipRateLimiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	for ip, b := range l.entries {
		if now.Sub(b.lastSeen) > l.idleTTL {
			delete(l.entries, ip)
		}
	}
}

func (l *ipRateLimiter) evictOldestLocked() {
	var oldestIP string
	var oldestSeen time.Time
	for ip, b := range l.entries {
		if oldestIP == "" || b.lastSeen.Before(oldestSeen) {
			oldestIP = ip
			oldestSeen = b.lastSeen
		}
	}
	if oldestIP != "" {
		delete(l.entries, oldestIP)
	}
}

// clientIP extracts the direct TCP peer IP from RemoteAddr. It deliberately
// ignores X-Forwarded-For and other client-controlled forwarding headers.
func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	if host == "" {
		return "unknown"
	}
	return host
}
