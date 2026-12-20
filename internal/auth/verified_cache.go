package auth

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"sync"
	"time"

	"github.com/lochgeo/gorp/internal/algset"
	"github.com/lochgeo/gorp/internal/config"
	"github.com/lochgeo/gorp/internal/metrics"
)

// VerifiedCacheStats is a counts-only snapshot of the verified-token cache
// for admin/metrics visibility. It never contains token hashes, subjects, or
// any identity values.
type VerifiedCacheStats struct {
	Enabled     bool   `json:"enabled"`
	Entries     int    `json:"entries"`
	Bytes       int64  `json:"bytes"`
	MaxEntries  int    `json:"max_entries,omitempty"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
	Hits        uint64 `json:"hits"`
	Misses      uint64 `json:"misses"`
	Evictions   uint64 `json:"evictions"`
	Expirations uint64 `json:"expirations"`
}

// verifiedCacheKey scopes a cached verification by token hash, issuer, and
// verification-policy generation. The raw token is never stored.
type verifiedCacheKey struct {
	hash       [32]byte
	issuer     string
	generation [32]byte
}

type verifiedCacheEntry struct {
	key       verifiedCacheKey
	identity  *Identity // owned clone; never handed out directly
	expiresAt time.Time // min(admission+ttl, exp+clock_skew); not served at/after
	validFrom time.Time // skew-adjusted max(nbf, iat), zero when absent
	size      int64
}

// verifiedTokenCache is a bounded LRU cache of successful verifications.
// Both an entry cap and a byte cap are hard bounds: admission beyond either
// evicts least-recently-used entries, and an entry larger than the byte cap
// is never admitted. Expired entries are removed lazily on access and still
// count against the caps until then, so memory stays bounded under a
// valid-token flood regardless of expiry churn.
type verifiedTokenCache struct {
	mu         sync.Mutex
	generation [32]byte
	maxEntries int
	maxBytes   int64
	ttl        time.Duration
	metrics    *metrics.Metrics

	entries map[verifiedCacheKey]*list.Element
	lru     *list.List // front = most recently used; values are *verifiedCacheEntry
	bytes   int64

	hits        uint64
	misses      uint64
	evictions   uint64
	expirations uint64
}

func newVerifiedTokenCache(cfg config.VerifiedCacheConfig, generation [32]byte, m *metrics.Metrics) *verifiedTokenCache {
	maxEntries := cfg.EffectiveMaxEntries()
	maxBytes := cfg.EffectiveMaxBytes()
	if maxBytes <= 0 {
		maxBytes = config.DefaultVerifiedCacheMaxBytes
	}
	return &verifiedTokenCache{
		generation: generation,
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		ttl:        cfg.EffectiveTTL(),
		metrics:    m,
		entries:    make(map[verifiedCacheKey]*list.Element),
		lru:        list.New(),
	}
}

// policyGeneration fingerprints the parts of configuration that decide
// whether a verification succeeds: per-issuer audiences and effective
// algorithms, clock skew, max lifetime, token size limit, RSA floor, and the
// extra-claims mapping. Any policy change yields a different generation, so
// entries admitted under the old policy can never be served under the new
// one. (A hot reload also builds a fresh Verifier with an empty cache, so
// this is defence in depth for long-lived Verifier instances.)
func policyGeneration(cfg *config.Config, policies map[string]*issuerPolicy) [32]byte {
	h := sha256.New()
	write := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(b)
	}
	writeString := func(s string) { write([]byte(s)) }
	writeString(intString(cfg.Token.EffectiveMinRSABits()))
	writeString(durationString(cfg.Token.ClockSkew.Duration))
	writeString(durationString(cfg.Token.MaxLifetime.Duration))
	writeString(intString(cfg.Token.MaxSizeBytes))

	issuers := make([]string, 0, len(policies))
	for issuer := range policies {
		issuers = append(issuers, issuer)
	}
	sort.Strings(issuers)
	for _, issuer := range issuers {
		policy := policies[issuer]
		writeString("issuer")
		writeString(policy.issuer)
		audiences := make([]string, 0, len(policy.audiences))
		for aud := range policy.audiences {
			audiences = append(audiences, aud)
		}
		sort.Strings(audiences)
		for _, aud := range audiences {
			writeString("aud")
			writeString(aud)
		}
		for _, alg := range algset.Supported {
			if _, ok := policy.allowed[alg]; ok {
				writeString("alg")
				writeString(alg)
			}
		}
	}

	headers := make([]string, 0, len(cfg.Headers.Identity.ExtraClaims))
	for header := range cfg.Headers.Identity.ExtraClaims {
		headers = append(headers, header)
	}
	sort.Strings(headers)
	for _, header := range headers {
		writeString("extra")
		writeString(header)
		writeString(cfg.Headers.Identity.ExtraClaims[header])
	}

	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func durationString(d time.Duration) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(d.Nanoseconds()))
	return string(buf[:])
}

func intString(v int) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	return string(buf[:])
}

func (c *verifiedTokenCache) keyFor(token, issuer string) verifiedCacheKey {
	return verifiedCacheKey{
		hash:       sha256.Sum256([]byte(token)),
		issuer:     issuer,
		generation: c.generation,
	}
}

// get returns a clone of the cached identity on a hit. A miss (absent,
// expired, or not-yet-valid under a backwards clock) is counted and reported
// as ok=false so the caller falls through to full verification.
func (c *verifiedTokenCache) get(key verifiedCacheKey, now time.Time) (*Identity, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		c.misses++
		c.metrics.IncVerifiedCacheMiss(key.issuer)
		return nil, false
	}
	entry := elem.Value.(*verifiedCacheEntry)
	if c.expiredLocked(entry, now) {
		c.removeLocked(elem)
		c.expirations++
		c.misses++
		c.metrics.IncVerifiedCacheMiss(key.issuer)
		c.metrics.SetVerifiedCacheSize(len(c.entries), c.bytes)
		return nil, false
	}
	c.hits++
	c.metrics.IncVerifiedCacheHit(key.issuer)
	c.lru.MoveToFront(elem)
	return cloneIdentity(entry.identity), true
}

// expiredLocked reports whether entry must not be served at now. Serving at
// exactly expiresAt is treated as expired; the caller then falls through to
// full verification, which remains authoritative at the exp+skew boundary.
func (c *verifiedTokenCache) expiredLocked(entry *verifiedCacheEntry, now time.Time) bool {
	if !entry.validFrom.IsZero() && now.Before(entry.validFrom) {
		return true
	}
	return !now.Before(entry.expiresAt)
}

// put admits a successful verification. identity is cloned for storage, so
// later caller mutation cannot poison the cache. An entry whose estimated
// size exceeds the byte cap is never admitted.
func (c *verifiedTokenCache) put(key verifiedCacheKey, identity *Identity, expiresAt time.Time) {
	size := estimateIdentitySize(identity)
	if size > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[key]; ok {
		old := elem.Value.(*verifiedCacheEntry)
		c.bytes -= old.size
		entry := &verifiedCacheEntry{
			key:       key,
			identity:  cloneIdentity(identity),
			expiresAt: expiresAt,
			validFrom: identity.validFrom,
			size:      size,
		}
		elem.Value = entry
		c.bytes += size
		c.lru.MoveToFront(elem)
	} else {
		entry := &verifiedCacheEntry{
			key:       key,
			identity:  cloneIdentity(identity),
			expiresAt: expiresAt,
			validFrom: identity.validFrom,
			size:      size,
		}
		elem := c.lru.PushFront(entry)
		c.entries[key] = elem
		c.bytes += size
	}

	// Hard caps: evict least-recently-used entries until both bounds hold.
	// The just-admitted entry is at the front, so it is evicted last; its
	// size already fits maxBytes, and maxEntries >= 1, so the loop
	// terminates with the new entry retained unless caps were reconfigured.
	for len(c.entries) > c.maxEntries || c.bytes > c.maxBytes {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*verifiedCacheEntry)
		c.removeLocked(back)
		c.evictions++
		c.metrics.IncVerifiedCacheEviction(evicted.key.issuer)
	}
	c.metrics.SetVerifiedCacheSize(len(c.entries), c.bytes)
}

// recordMiss counts a lookup that was not served from the cache (for example
// because issuer keys are stale) without touching stored entries.
func (c *verifiedTokenCache) recordMiss(issuer string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.misses++
	c.metrics.IncVerifiedCacheMiss(issuer)
}

func (c *verifiedTokenCache) removeLocked(elem *list.Element) {
	entry := elem.Value.(*verifiedCacheEntry)
	c.lru.Remove(elem)
	delete(c.entries, entry.key)
	c.bytes -= entry.size
	if c.bytes < 0 {
		c.bytes = 0
	}
}

func (c *verifiedTokenCache) stats() VerifiedCacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return VerifiedCacheStats{
		Enabled:     true,
		Entries:     len(c.entries),
		Bytes:       c.bytes,
		MaxEntries:  c.maxEntries,
		MaxBytes:    c.maxBytes,
		Hits:        c.hits,
		Misses:      c.misses,
		Evictions:   c.evictions,
		Expirations: c.expirations,
	}
}

func cloneIdentity(id *Identity) *Identity {
	if id == nil {
		return nil
	}
	out := *id
	if id.Audiences != nil {
		out.Audiences = append([]string(nil), id.Audiences...)
	}
	if id.Scopes != nil {
		out.Scopes = append([]string(nil), id.Scopes...)
	}
	if id.ExtraHeaders != nil {
		out.ExtraHeaders = make(map[string]string, len(id.ExtraHeaders))
		for k, v := range id.ExtraHeaders {
			out.ExtraHeaders[k] = v
		}
	}
	return &out
}

// estimateIdentitySize returns a conservative byte estimate for a cached
// identity snapshot: fixed overhead (key, timestamps, list/map bookkeeping)
// plus every stored string and per-slice/map-entry overhead. Identity
// strings are bounded by token.max_size_bytes at admission, so this estimate
// plus the entry/byte caps bounds cache memory.
func estimateIdentitySize(id *Identity) int64 {
	size := int64(512) // hash + issuer/policy keys, timestamps, entry/list/map overhead (conservative)
	size += int64(len(id.Subject) + len(id.Issuer) + len(id.ClientID) + len(id.Algorithm) + len(id.KeyID))
	for _, s := range id.Audiences {
		size += int64(len(s)) + 16
	}
	for _, s := range id.Scopes {
		size += int64(len(s)) + 16
	}
	for header, value := range id.ExtraHeaders {
		size += int64(len(header)+len(value)) + 32
	}
	return size
}
