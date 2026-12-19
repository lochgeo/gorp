package proxy

import (
	"sync"
	"time"
)

const defaultErrorLogWindow = 10 * time.Second

// errorLogLimiter bounds upstream error logging to one emitted line per route
// per window. Suppressed errors are counted and attached to the next emitted
// line so operators can see how many were hidden.
type errorLogLimiter struct {
	mu         sync.Mutex
	window     time.Duration
	now        func() time.Time
	lastLog    time.Time
	suppressed uint64
}

func newErrorLogLimiter(window time.Duration) *errorLogLimiter {
	if window <= 0 {
		window = defaultErrorLogWindow
	}
	return &errorLogLimiter{
		window: window,
		now:    time.Now,
	}
}

// allow reports whether a log line should be emitted and how many errors were
// suppressed since the previous emitted line.
func (l *errorLogLimiter) allow() (emit bool, suppressed uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.lastLog.IsZero() || now.Sub(l.lastLog) >= l.window {
		suppressed = l.suppressed
		l.suppressed = 0
		l.lastLog = now
		return true, suppressed
	}
	l.suppressed++
	return false, 0
}
