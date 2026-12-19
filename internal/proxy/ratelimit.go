package proxy

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultRateLimiterMaxEntries    = 65536
	defaultRateLimiterIdleTTL       = 10 * time.Minute
	defaultRateLimiterSweepInterval = time.Minute
	rateLimiterShards               = 64
	rateLimiterEvictionSample       = 8
)

// limiterConfig is the reloadable rate/burst pair stored atomically so a live
// limiter can be reconfigured without dropping its buckets.
type limiterConfig struct {
	rate  float64
	burst float64
}

// IPRateLimiter is a sharded per-IP token-bucket limiter. Distinct peer IPs
// hash to different shards so unrelated clients rarely contend on a mutex.
// App owns the limiter and shares it across handler generations so buckets
// survive hot reloads while rate limiting stays enabled.
type IPRateLimiter struct {
	config        atomic.Pointer[limiterConfig]
	maxEntries    int
	idleTTL       time.Duration
	sweepInterval time.Duration
	now           func() time.Time
	shards        []limiterShard
}

type limiterShard struct {
	mu        sync.Mutex
	entries   map[netip.Addr]*tokenBucket
	lastSweep time.Time
	capacity  int
}

type tokenBucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

// NewIPRateLimiter builds a sharded limiter with the default bounded entry
// count. A nil now uses time.Now.
func NewIPRateLimiter(ratePerSecond, burst float64, now func() time.Time) *IPRateLimiter {
	return newIPRateLimiter(ratePerSecond, burst, defaultRateLimiterMaxEntries, now)
}

func newIPRateLimiter(ratePerSecond, burst float64, maxEntries int, now func() time.Time) *IPRateLimiter {
	if maxEntries <= 0 {
		maxEntries = defaultRateLimiterMaxEntries
	}
	if now == nil {
		now = time.Now
	}
	shardCount := rateLimiterShards
	if maxEntries < shardCount {
		shardCount = maxEntries
	}
	l := &IPRateLimiter{
		maxEntries:    maxEntries,
		idleTTL:       defaultRateLimiterIdleTTL,
		sweepInterval: defaultRateLimiterSweepInterval,
		now:           now,
		shards:        make([]limiterShard, shardCount),
	}
	l.config.Store(&limiterConfig{rate: ratePerSecond, burst: burst})
	base, remainder := maxEntries/shardCount, maxEntries%shardCount
	for i := range l.shards {
		capacity := base
		if i < remainder {
			capacity++
		}
		l.shards[i] = limiterShard{
			entries:  make(map[netip.Addr]*tokenBucket),
			capacity: capacity,
		}
	}
	return l
}

// Reconfigure updates the rate and burst of a live limiter without clearing
// existing buckets. Tokens above the new burst are clamped on the next check.
func (l *IPRateLimiter) Reconfigure(ratePerSecond, burst float64) {
	if l == nil {
		return
	}
	l.config.Store(&limiterConfig{rate: ratePerSecond, burst: burst})
}

// Allow consumes one token for ip. Unparseable peer addresses share a single
// zero-address bucket; clientIP returns the zero Addr for them.
func (l *IPRateLimiter) Allow(ip netip.Addr) bool {
	if l == nil {
		return true
	}
	cfg := l.config.Load()
	if cfg == nil || cfg.rate <= 0 {
		return true
	}
	shard := &l.shards[shardIndex(ip, len(l.shards))]
	now := l.now()

	shard.mu.Lock()
	defer shard.mu.Unlock()

	if shard.lastSweep.IsZero() {
		shard.lastSweep = now
	} else if l.sweepInterval > 0 && now.Sub(shard.lastSweep) >= l.sweepInterval {
		shard.sweepLocked(now, l.idleTTL)
	}

	b, ok := shard.entries[ip]
	if !ok {
		if len(shard.entries) >= shard.capacity {
			shard.evictSampleLocked()
		}
		b = &tokenBucket{tokens: cfg.burst, last: now}
		shard.entries[ip] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * cfg.rate
	}
	if b.tokens > cfg.burst {
		b.tokens = cfg.burst
	}
	b.last = now
	b.lastSeen = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// allow is a convenience wrapper for tests that use string addresses. The
// request path uses Allow with a netip.Addr to avoid per-request string work.
func (l *IPRateLimiter) allow(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		addr = netip.Addr{}
	}
	return l.Allow(addr)
}

// shardIndex hashes the binary address with FNV-1a without allocating.
func shardIndex(ip netip.Addr, shards int) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	if ip.Is4() {
		b := ip.As4()
		for _, c := range b[:] {
			h = (h ^ uint32(c)) * prime32
		}
	} else {
		b := ip.As16()
		for _, c := range b[:] {
			h = (h ^ uint32(c)) * prime32
		}
	}
	return h % uint32(shards)
}

func (s *limiterShard) sweepLocked(now time.Time, idleTTL time.Duration) {
	s.lastSweep = now
	for ip, b := range s.entries {
		if now.Sub(b.lastSeen) > idleTTL {
			delete(s.entries, ip)
		}
	}
}

// evictSampleLocked evicts the oldest entry among a small random sample rather
// than scanning the whole shard. Go randomizes map iteration order, so sampling
// a few entries approximates oldest-first eviction at bounded O(1) cost.
func (s *limiterShard) evictSampleLocked() {
	var victim netip.Addr
	var oldest time.Time
	n := 0
	for ip, b := range s.entries {
		if n == 0 || b.lastSeen.Before(oldest) {
			victim, oldest = ip, b.lastSeen
		}
		n++
		if n >= rateLimiterEvictionSample {
			break
		}
	}
	if n > 0 {
		delete(s.entries, victim)
	}
}

// bucket returns the bucket for ip, if one exists (used by tests).
func (l *IPRateLimiter) bucket(ip netip.Addr) (*tokenBucket, bool) {
	shard := &l.shards[shardIndex(ip, len(l.shards))]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	b, ok := shard.entries[ip]
	return b, ok
}

// entryCount reports the number of live buckets across all shards (used by tests).
func (l *IPRateLimiter) entryCount() int {
	total := 0
	for i := range l.shards {
		l.shards[i].mu.Lock()
		total += len(l.shards[i].entries)
		l.shards[i].mu.Unlock()
	}
	return total
}

// clientIP extracts the direct TCP peer IP from RemoteAddr. It deliberately
// ignores X-Forwarded-For and other client-controlled forwarding headers.
// The zero netip.Addr represents an unparseable peer (shared bucket).
func clientIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap()
	}
	return netip.Addr{}
}
