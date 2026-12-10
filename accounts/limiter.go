package accounts

import (
	"sync"
	"time"
)

// limiter counts failed logins per email and per client IP in a fixed
// window. It is in-memory: limits reset when the service restarts, and
// each replica counts separately.
type limiter struct {
	mu       sync.Mutex
	window   time.Duration
	perEmail int
	perIP    int
	counts   map[string]*bucket
	now      func() time.Time
}

type bucket struct {
	n     int
	start time.Time
}

func newLimiter(window time.Duration, perEmail, perIP int) *limiter {
	return &limiter{window: window, perEmail: perEmail, perIP: perIP, counts: map[string]*bucket{}, now: time.Now}
}

func (l *limiter) count(key string) int {
	b, ok := l.counts[key]
	if !ok || l.now().Sub(b.start) >= l.window {
		return 0
	}
	return b.n
}

func (l *limiter) allow(email, ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count("e:"+email) < l.perEmail && l.count("i:"+ip) < l.perIP
}

func (l *limiter) fail(email, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.counts) > 100_000 {
		l.sweep()
	}
	for _, key := range []string{"e:" + email, "i:" + ip} {
		b, ok := l.counts[key]
		if !ok || l.now().Sub(b.start) >= l.window {
			b = &bucket{start: l.now()}
			l.counts[key] = b
		}
		b.n++
	}
}

// reset clears an email's failures after a successful login. The IP
// count is kept, so one valid account can't be used to clear the
// counter while guessing others from the same address.
func (l *limiter) reset(email string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.counts, "e:"+email)
}

func (l *limiter) sweep() {
	for key, b := range l.counts {
		if l.now().Sub(b.start) >= l.window {
			delete(l.counts, key)
		}
	}
}
