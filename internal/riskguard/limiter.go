package riskguard

import (
	"sort"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// Limits are per-credential admission limits. Zero disables a limit.
type Limits struct {
	MaxConcurrent        int
	RequestsPer10s       int
	RequestsPerMinute    int
	RequestsPerHour      int
	InputTokensPerMinute int
}

// LimitsFromConfig converts the YAML limits, treating negatives as disabled.
func LimitsFromConfig(c config.AntigravityCredentialLimits) Limits {
	clamp := func(v int) int {
		if v < 0 {
			return 0
		}
		return v
	}
	return Limits{
		MaxConcurrent:        clamp(c.MaxConcurrent),
		RequestsPer10s:       clamp(c.RequestsPer10s),
		RequestsPerMinute:    clamp(c.RequestsPerMinute),
		RequestsPerHour:      clamp(c.RequestsPerHour),
		InputTokensPerMinute: clamp(c.InputTokensPerMinute),
	}
}

// Enabled reports whether any limit is set.
func (l Limits) Enabled() bool {
	return l.MaxConcurrent > 0 || l.RequestsPer10s > 0 || l.RequestsPerMinute > 0 || l.RequestsPerHour > 0 || l.InputTokensPerMinute > 0
}

// historyWindow is how much admission history the limits need.
func (l Limits) historyWindow() time.Duration {
	switch {
	case l.RequestsPerHour > 0:
		return time.Hour
	case l.RequestsPerMinute > 0 || l.InputTokensPerMinute > 0:
		return time.Minute
	case l.RequestsPer10s > 0:
		return 10 * time.Second
	default:
		return 0
	}
}

// Decision is the outcome of an admission check.
type Decision struct {
	OK bool
	// Reason names the limit that refused admission.
	Reason string
	// RetryAfter is when the refusing limit frees a slot.
	RetryAfter time.Duration
}

type tokenEvent struct {
	at     time.Time
	tokens int64
}

type credentialWindow struct {
	inFlight int
	requests []time.Time
	tokens   []tokenEvent
}

// Limiter enforces Limits per credential key.
type Limiter struct {
	mu    sync.Mutex
	creds map[string]*credentialWindow
}

var defaultLimiter = &Limiter{}

// DefaultLimiter returns the process-wide limiter.
func DefaultLimiter() *Limiter { return defaultLimiter }

func (l *Limiter) reset() {
	l.mu.Lock()
	l.creds = nil
	l.mu.Unlock()
}

// Admit checks limits for key and, when they allow it, records the request and
// returns a release function that ends its in-flight slot. Release is
// idempotent. A refused admission records nothing.
func (l *Limiter) Admit(key string, limits Limits, inputTokens int64) (func(), Decision) {
	noop := func() {}
	if l == nil || key == "" || !limits.Enabled() {
		return noop, Decision{OK: true}
	}
	at := now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.creds == nil {
		l.creds = make(map[string]*credentialWindow)
	}
	w := l.creds[key]
	if w == nil {
		w = &credentialWindow{}
		l.creds[key] = w
	}
	w.prune(at, limits.historyWindow())

	if limits.MaxConcurrent > 0 && w.inFlight >= limits.MaxConcurrent {
		return noop, Decision{Reason: "max_concurrent", RetryAfter: time.Second}
	}
	for _, rate := range []struct {
		limit  int
		window time.Duration
		reason string
	}{
		{limits.RequestsPer10s, 10 * time.Second, "requests_per_10s"},
		{limits.RequestsPerMinute, time.Minute, "requests_per_minute"},
		{limits.RequestsPerHour, time.Hour, "requests_per_hour"},
	} {
		if rate.limit <= 0 {
			continue
		}
		inWindow := w.requestsSince(at.Add(-rate.window))
		if len(inWindow) >= rate.limit {
			// The slot frees when the oldest request that still counts leaves the window.
			oldest := inWindow[len(inWindow)-rate.limit]
			return noop, Decision{Reason: rate.reason, RetryAfter: positive(oldest.Add(rate.window).Sub(at))}
		}
	}
	if limits.InputTokensPerMinute > 0 && inputTokens > 0 {
		var used int64
		for _, ev := range w.tokens {
			if ev.at.After(at.Add(-time.Minute)) {
				used += ev.tokens
			}
		}
		// One oversized request may run in an empty window; otherwise it could never pass.
		if used > 0 && used+inputTokens > int64(limits.InputTokensPerMinute) {
			return noop, Decision{Reason: "input_tokens_per_minute", RetryAfter: positive(w.tokens[0].at.Add(time.Minute).Sub(at))}
		}
	}

	w.inFlight++
	if limits.historyWindow() > 0 {
		w.requests = append(w.requests, at)
	}
	if limits.InputTokensPerMinute > 0 && inputTokens > 0 {
		w.tokens = append(w.tokens, tokenEvent{at: at, tokens: inputTokens})
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			if cur := l.creds[key]; cur != nil && cur.inFlight > 0 {
				cur.inFlight--
			}
			l.mu.Unlock()
		})
	}
	return release, Decision{OK: true}
}

// InFlight returns the in-flight count for key.
func (l *Limiter) InFlight(key string) int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.creds[key]; w != nil {
		return w.inFlight
	}
	return 0
}

func (w *credentialWindow) prune(at time.Time, history time.Duration) {
	cutoff := at.Add(-history)
	idx := sort.Search(len(w.requests), func(i int) bool { return w.requests[i].After(cutoff) })
	if idx > 0 {
		w.requests = append(w.requests[:0], w.requests[idx:]...)
	}
	tokenCutoff := at.Add(-time.Minute)
	keep := 0
	for keep < len(w.tokens) && !w.tokens[keep].at.After(tokenCutoff) {
		keep++
	}
	if keep > 0 {
		w.tokens = append(w.tokens[:0], w.tokens[keep:]...)
	}
}

func (w *credentialWindow) requestsSince(cutoff time.Time) []time.Time {
	idx := sort.Search(len(w.requests), func(i int) bool { return w.requests[i].After(cutoff) })
	return w.requests[idx:]
}

func positive(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	return d
}
