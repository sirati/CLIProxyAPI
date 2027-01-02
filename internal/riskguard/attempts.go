package riskguard

import (
	"context"
	"sync"
)

type requestAttemptsKey struct{}

// RequestAttempts counts upstream attempts made for one client request across
// credentials, retry rounds and bootstrap retries.
type RequestAttempts struct {
	mu         sync.Mutex
	count      int
	lastAuthID string
	lastClass  Class
}

// WithRequestAttempts installs a request attempt counter unless ctx already
// carries one, so nested entry points share the outermost counter.
func WithRequestAttempts(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if RequestAttemptsFrom(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, requestAttemptsKey{}, &RequestAttempts{})
}

// RequestAttemptsFrom returns the request attempt counter, or nil.
func RequestAttemptsFrom(ctx context.Context) *RequestAttempts {
	if ctx == nil {
		return nil
	}
	attempts, _ := ctx.Value(requestAttemptsKey{}).(*RequestAttempts)
	return attempts
}

// Count returns the number of attempts begun so far.
func (r *RequestAttempts) Count() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// Begin records a new upstream attempt on authID. It returns the retry number
// (0 for the first attempt) and the credential selection reason: "initial",
// "rotation" or "same_credential_retry", suffixed with ":<class>" when the
// previous attempt failed with a classified error.
func (r *RequestAttempts) Begin(authID string) (int, string) {
	if r == nil {
		return 0, "initial"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	retry := r.count
	reason := "initial"
	if retry > 0 {
		reason = "rotation"
		if authID == r.lastAuthID {
			reason = "same_credential_retry"
		}
		if r.lastClass != ClassNone {
			reason += ":" + string(r.lastClass)
		}
	}
	r.count++
	r.lastAuthID = authID
	r.lastClass = ClassNone
	return retry, reason
}

// RecordClass records the failure class of the current attempt so the next
// selection reason can name it.
func (r *RequestAttempts) RecordClass(class Class) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.lastClass = class
	r.mu.Unlock()
}
