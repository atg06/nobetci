package engine

import (
	"context"
	"math"
	"sync"
	"time"
)

// Limiter stdlib tabanlı token bucket hız sınırlayıcıdır. OZ-002
// protocols.Limiter arayüzünü karşılar.
type Limiter struct {
	mu     sync.Mutex
	rate   float64 // saniyedeki token
	burst  float64
	tokens float64
	last   time.Time
}

// NewLimiter saniyede rate istek izin verir. rate <= 0 ise nil (sınırsız) döner.
func NewLimiter(rate float64) *Limiter {
	if rate <= 0 {
		return nil
	}
	return newLimiter(rate, math.Max(1, math.Ceil(rate)))
}

func newLimiter(rate, burst float64) *Limiter {
	return &Limiter{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

// Wait bir token alana ya da ctx iptal olana kadar bekler. nil Limiter sınırsızdır.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	l.tokens = math.Min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	l.tokens--
	var wait time.Duration
	if l.tokens < 0 {
		wait = time.Duration(-l.tokens / l.rate * float64(time.Second))
	}
	l.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
