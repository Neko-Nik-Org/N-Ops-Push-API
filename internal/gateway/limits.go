package gateway

import (
	"sync"
	"time"
)

// ReplayGuard remembers recently delivered notifications so a captured
// request cannot be replayed within the window. It holds at most capacity
// entries; when full, the oldest is forgotten first.
type ReplayGuard struct {
	mu       sync.Mutex
	window   time.Duration
	capacity int
	now      func() time.Time
	expires  map[string]time.Time
	order    []replayEntry // insertion order == expiry order
}

type replayEntry struct {
	key     string
	expires time.Time
}

// NewReplayGuard remembers keys for window, holding at most capacity of them.
func NewReplayGuard(window time.Duration, capacity int) *ReplayGuard {
	return &ReplayGuard{
		window:   window,
		capacity: capacity,
		now:      time.Now,
		expires:  make(map[string]time.Time),
	}
}

// Reserve records key and reports true, or reports false if key was already
// recorded within the window. Reserving before sending and calling Forget on
// failure makes two identical entries in one batch send only once.
func (g *ReplayGuard) Reserve(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.purge(now)
	if exp, ok := g.expires[key]; ok && exp.After(now) {
		return false
	}
	for len(g.expires) >= g.capacity && len(g.order) > 0 {
		g.dropOldest()
	}
	exp := now.Add(g.window)
	g.expires[key] = exp
	g.order = append(g.order, replayEntry{key, exp})
	return true
}

// Forget removes key, used when the send it guarded did not happen.
func (g *ReplayGuard) Forget(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.expires, key)
}

// purge forgets every entry whose window has passed. Callers hold g.mu.
func (g *ReplayGuard) purge(now time.Time) {
	for len(g.order) > 0 && !g.order[0].expires.After(now) {
		g.dropOldest()
	}
}

// dropOldest forgets the entry that was inserted first. Callers hold g.mu.
func (g *ReplayGuard) dropOldest() {
	e := g.order[0]
	g.order = g.order[1:]
	// Only delete if the map still holds this exact entry (it may have been
	// forgotten and reserved again later).
	if exp, ok := g.expires[e.key]; ok && exp.Equal(e.expires) {
		delete(g.expires, e.key)
	}
}

// Budget allows at most max events per period, sliding. The gateway uses it
// to cap how many devices it reports as "unknown" per hour, so a
// misconfiguration cannot make the Main API delete every registration at once.
type Budget struct {
	mu     sync.Mutex
	max    int
	period time.Duration
	now    func() time.Time
	events []time.Time
}

// NewBudget allows max events in any sliding period.
func NewBudget(max int, period time.Duration) *Budget {
	return &Budget{max: max, period: period, now: time.Now}
}

// Take uses one unit and reports true, or reports false when none is left.
func (b *Budget) Take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	cut := 0
	for cut < len(b.events) && !b.events[cut].After(now.Add(-b.period)) {
		cut++
	}
	b.events = b.events[cut:]
	if len(b.events) >= b.max {
		return false
	}
	b.events = append(b.events, now)
	return true
}

// RateLimiter is a token bucket per caller: each caller gets perMinute
// requests per minute with bursts up to perMinute.
type RateLimiter struct {
	mu        sync.Mutex
	perMinute float64
	now       func() time.Time
	buckets   map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter gives every caller perMinute requests per minute.
func NewRateLimiter(perMinute int) *RateLimiter {
	return &RateLimiter{perMinute: float64(perMinute), now: time.Now, buckets: make(map[string]*bucket)}
}

// Allow takes one token for caller and reports whether one was available.
func (r *RateLimiter) Allow(caller string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	b, ok := r.buckets[caller]
	if !ok {
		b = &bucket{tokens: r.perMinute, last: now}
		r.buckets[caller] = b
	}
	b.tokens += now.Sub(b.last).Minutes() * r.perMinute
	if b.tokens > r.perMinute {
		b.tokens = r.perMinute
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
