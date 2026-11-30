package ctx

import (
	"context"
	"sync/atomic"
)

type activityKey struct{}

// Activity accounts for the asynchronous work owned by one logical inbound flow.
// Each new worker acquires its reference while its caller is still running.
type Activity struct {
	Revoked context.Context
	refs    atomic.Int64
	finish  func()
}

func WithActivity(parent, revoked context.Context, finish func()) (context.Context, *Activity) {
	a := &Activity{Revoked: revoked, finish: finish}
	a.refs.Store(1)
	return context.WithValue(parent, activityKey{}, a), a
}

func ActivityFromContext(ctx context.Context) *Activity {
	a, _ := ctx.Value(activityKey{}).(*Activity)
	return a
}

func (a *Activity) Release() {
	if a.refs.Add(-1) == 0 {
		a.finish()
	}
}

func (a *Activity) Go(f func()) bool {
	if a == nil {
		go f()
		return true
	}
	if !a.acquire() {
		return false
	}
	go func() {
		defer a.Release()
		f()
	}()
	return true
}

func (a *Activity) acquire() bool {
	for {
		n := a.refs.Load()
		if n == 0 {
			return false
		}
		if a.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
