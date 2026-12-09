package gateway

import (
	"fmt"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestReplayGuardWindow(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	g := NewReplayGuard(5*time.Minute, 100)
	g.now = c.now

	if !g.Reserve("a") {
		t.Fatal("first Reserve failed")
	}
	if g.Reserve("a") {
		t.Fatal("repeat within window accepted")
	}
	c.advance(5*time.Minute + time.Second)
	if !g.Reserve("a") {
		t.Fatal("repeat after window rejected")
	}
}

func TestReplayGuardForget(t *testing.T) {
	g := NewReplayGuard(time.Minute, 100)
	g.Reserve("a")
	g.Forget("a")
	if !g.Reserve("a") {
		t.Fatal("forgotten key still blocked")
	}
}

func TestReplayGuardCapacity(t *testing.T) {
	g := NewReplayGuard(time.Hour, 3)
	for i := 0; i < 5; i++ {
		g.Reserve(fmt.Sprint(i))
	}
	if len(g.expires) != 3 {
		t.Fatalf("holds %d entries, want 3", len(g.expires))
	}
	// The oldest were evicted, the newest are still blocked.
	if !g.Reserve("0") {
		t.Error("evicted key still blocked")
	}
	if g.Reserve("4") {
		t.Error("newest key not blocked")
	}
}

func TestBudget(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	b := NewBudget(2, time.Hour)
	b.now = c.now
	if !b.Take() || !b.Take() {
		t.Fatal("budget refused within limit")
	}
	if b.Take() {
		t.Fatal("budget allowed over limit")
	}
	c.advance(time.Hour + time.Second)
	if !b.Take() {
		t.Fatal("budget did not refill")
	}
}

func TestRateLimiter(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	r := NewRateLimiter(60) // one per second
	r.now = c.now
	for i := 0; i < 60; i++ {
		if !r.Allow("k") {
			t.Fatalf("request %d refused within burst", i)
		}
	}
	if r.Allow("k") {
		t.Fatal("request over burst allowed")
	}
	if !r.Allow("other") {
		t.Fatal("callers share a bucket")
	}
	c.advance(2 * time.Second)
	if !r.Allow("k") || !r.Allow("k") || r.Allow("k") {
		t.Fatal("refill is not one token per second")
	}
}
