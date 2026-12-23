package exec

import (
	"context"
	"sync/atomic"
	"time"
)

// Pool limits concurrent command executions and enforces default/max timeouts.
type Pool struct {
	sem            chan struct{}
	inUse          atomic.Int64
	defaultTimeout time.Duration
	maxTimeout     time.Duration
}

// NewPool creates an execution pool. Defaults: maxConcurrency=5, defaultTimeout=600s, maxTimeout=3600s.
func NewPool(maxConcurrency int, defaultTimeout, maxTimeout time.Duration) *Pool {
	if maxConcurrency <= 0 {
		maxConcurrency = 5
	}
	if defaultTimeout <= 0 {
		defaultTimeout = 600 * time.Second
	}
	if maxTimeout <= 0 {
		maxTimeout = 3600 * time.Second
	}
	if defaultTimeout > maxTimeout {
		defaultTimeout = maxTimeout
	}
	return &Pool{
		sem:            make(chan struct{}, maxConcurrency),
		defaultTimeout: defaultTimeout,
		maxTimeout:     maxTimeout,
	}
}

// Acquire blocks until a concurrency slot is available or ctx is cancelled.
// The returned release func must be called exactly once.
func (p *Pool) Acquire(ctx context.Context) (func(), error) {
	select {
	case p.sem <- struct{}{}:
		p.inUse.Add(1)
		var released atomic.Bool
		return func() {
			if released.CompareAndSwap(false, true) {
				p.inUse.Add(-1)
				<-p.sem
			}
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ClampTimeout returns the effective timeout clamped to [defaultTimeout, maxTimeout].
func (p *Pool) ClampTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return p.defaultTimeout
	}
	if requested > p.maxTimeout {
		return p.maxTimeout
	}
	return requested
}

// Stats returns current in-use slots and total capacity.
func (p *Pool) Stats() (inUse, capacity int) {
	return int(p.inUse.Load()), cap(p.sem)
}
