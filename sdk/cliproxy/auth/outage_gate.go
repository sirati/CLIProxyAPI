package auth

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// An overloaded model answers with a server error, sometimes for half an
// hour: Antigravity with 503 "No capacity available"
// (MODEL_CAPACITY_EXHAUSTED), OpenAI with "Our servers are currently
// overloaded" (server_is_overloaded). A client that cannot wait that out
// itself, such as the Antigravity CLI or Codex under T3 Code, marks its
// requests with WithOutageHold. Such a request is never failed for an outage:
// it waits in the proxy and is sent again on the credential it was routed to,
// until the upstream answers.
//
// Each credential and model has one gate. While it is open every request goes
// straight through. The first outage error closes it for a second; from then
// on one waiting request at a time goes out, as a probe. A refused probe
// doubles the wait, up to five minutes. A probe that gets through halves it,
// and once it falls below a second the gate opens and everything still
// waiting goes. So a long outage costs the upstream one request every five
// minutes however many requests wait, and recovery ramps up over about five
// minutes instead of releasing every waiting request at once.
var (
	outageGateFirst   = time.Second
	outageGateMax     = 5 * time.Minute
	outageGateRecheck = 5 * time.Second // a waiting request notices a handoff this fast
)

type outageHoldKey struct{}

// WithOutageHold marks requests whose client waits as long as the proxy holds
// them, so an outage is waited out instead of returned.
func WithOutageHold(ctx context.Context) context.Context {
	return context.WithValue(ctx, outageHoldKey{}, true)
}

// HoldsThroughOutages reports whether ctx belongs to a request marked with
// WithOutageHold.
func HoldsThroughOutages(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	held, _ := ctx.Value(outageHoldKey{}).(bool)
	return held
}

func holdsThroughOutages(ctx context.Context) bool { return HoldsThroughOutages(ctx) }

type outageProbeKey struct{}

// WithOutageProbe marks ctx as a probe of a closed outage gate.
func WithOutageProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, outageProbeKey{}, true)
}

// IsOutageProbe reports whether ctx belongs to a probe that a closed outage
// gate sends. The gate already retries a refused probe, so an executor sends
// a probe once and skips its own quick same-credential retries; otherwise
// every probe would cost the upstream several requests.
func IsOutageProbe(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	probe, _ := ctx.Value(outageProbeKey{}).(bool)
	return probe
}

type outageGate struct {
	interval time.Duration // 0: open
	nextAt   time.Time     // earliest start of the next probe
	probing  bool          // a probe is out
	waiting  []uint64      // tickets of waiting requests, oldest first
	changed  chan struct{} // closed and replaced on every change
}

func (g *outageGate) broadcast() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *outageGate) drop(ticket uint64) bool {
	if ticket == 0 {
		return false
	}
	prev := len(g.waiting)
	g.waiting = slices.DeleteFunc(g.waiting, func(t uint64) bool { return t == ticket })
	return len(g.waiting) != prev
}

type outageGates struct {
	mu        sync.Mutex
	gates     map[string]*outageGate
	ticket    uint64
	wakeEpoch atomic.Uint64
}

var outageGateSets sync.Map // *Manager -> *outageGates

func (m *Manager) outageGates() *outageGates {
	if s, ok := outageGateSets.Load(m); ok {
		return s.(*outageGates)
	}
	s, _ := outageGateSets.LoadOrStore(m, &outageGates{gates: map[string]*outageGate{}})
	return s.(*outageGates)
}

// OutageHoldEnabled reports whether proxy-side outage holding is globally enabled
// under the active runtime configuration.
func (m *Manager) OutageHoldEnabled() bool {
	if m == nil {
		return true
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil {
		return true
	}
	return cfg.Routing.OutageHold.IsEnabled()
}

// OutageHoldEnabledForProvider reports whether proxy-side outage holding is enabled
// for provider under the active runtime configuration.
func (m *Manager) OutageHoldEnabledForProvider(provider string) bool {
	if m == nil {
		return true
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil {
		return true
	}
	return cfg.Routing.OutageHold.IsEnabledForProvider(provider)
}

func (m *Manager) outageGateMaxDuration() time.Duration {
	if m == nil {
		return outageGateMax
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil || strings.TrimSpace(cfg.Routing.OutageHold.MaxBackoff) == "" {
		return outageGateMax
	}
	return max(cfg.Routing.OutageHold.MaxBackoffDuration(outageGateMax), outageGateFirst)
}

func (m *Manager) isAuthAvailableForOutageWait(authID string) bool {
	if m == nil || strings.TrimSpace(authID) == "" {
		return false
	}
	m.mu.RLock()
	auth := m.auths[authID]
	var provider string
	available := false
	if auth != nil && !auth.Disabled && auth.Status != StatusDisabled {
		provider = auth.Provider
		available = true
	}
	m.mu.RUnlock()
	if !available {
		return false
	}
	return m.OutageHoldEnabledForProvider(provider)
}

func (s *outageGates) wakeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wakeEpoch.Add(1)
	for _, g := range s.gates {
		g.broadcast()
	}
}

func (s *outageGates) clearMatching(match func(authID, model string) bool, wakeOthers bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	cleared := 0
	for key, g := range s.gates {
		authID, model, _ := strings.Cut(key, "\x00")
		if match != nil && !match(authID, model) {
			if wakeOthers {
				g.broadcast()
			}
			continue
		}
		if g.interval > 0 || g.probing || len(g.waiting) > 0 {
			cleared++
		}
		g.interval = 0
		g.nextAt = time.Time{}
		g.probing = false
		g.waiting = nil
		g.broadcast()
		delete(s.gates, key)
	}
	s.wakeEpoch.Add(1)
	return cleared
}

func (s *outageGates) clampMax(maxBackoff time.Duration, now time.Time) {
	if maxBackoff <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	anyChanged := false
	for _, g := range s.gates {
		if g.interval <= 0 {
			continue
		}
		gateChanged := false
		if g.interval > maxBackoff {
			g.interval = maxBackoff
			gateChanged = true
		}
		if capAt := now.Add(maxBackoff); g.nextAt.After(capAt) {
			g.nextAt = capAt
			gateChanged = true
		}
		if gateChanged {
			g.broadcast()
			anyChanged = true
		}
	}
	if anyChanged {
		s.wakeEpoch.Add(1)
	}
}

// closedAuthIDs returns auth IDs whose gate for model is closed and cannot
// dispatch a probe right now.
func (s *outageGates) closedAuthIDs(model string, now time.Time) map[string]struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	var closed map[string]struct{}
	suffix := "\x00" + model
	for key, g := range s.gates {
		if g.interval == 0 || !strings.HasSuffix(key, suffix) {
			continue
		}
		// A gate that is due for a probe with nobody ahead in line stays eligible
		// so a probe can test recovery.
		if !g.probing && len(g.waiting) == 0 && !now.Before(g.nextAt) {
			continue
		}
		authID := strings.TrimSuffix(key, suffix)
		if authID == "" {
			continue
		}
		if closed == nil {
			closed = make(map[string]struct{})
		}
		closed[authID] = struct{}{}
	}
	return closed
}

// nextRetryAt reports whether (authID, model) currently has an active outage
// backoff preventing dispatch at now, along with its next probe timestamp.
func (s *outageGates) nextRetryAt(authID, model string, now time.Time) (time.Time, bool) {
	if s == nil || authID == "" || model == "" {
		return time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gates[authID+"\x00"+model]
	if g == nil || g.interval == 0 {
		return time.Time{}, false
	}
	if !g.probing && len(g.waiting) == 0 && !now.Before(g.nextAt) {
		return time.Time{}, false
	}
	return g.nextAt, true
}

// ResetOutageBackoffs clears active outage gates matching authID and model
// (empty matches all) and wakes any waiting requests.
func (m *Manager) ResetOutageBackoffs(authID, model string) int {
	if m == nil {
		return 0
	}
	authID = strings.TrimSpace(authID)
	model = strings.TrimSpace(model)
	cleared := m.outageGates().clearMatching(func(gateAuthID, gateModel string) bool {
		if authID != "" && gateAuthID != authID {
			return false
		}
		if model != "" && gateModel != model {
			return false
		}
		return true
	}, true)
	if cleared > 0 {
		m.NotifyAvailabilityChanged()
	}
	return cleared
}

func (m *Manager) resetOutageGatesForAuth(authID string, wakeOthers bool) int {
	if m == nil || strings.TrimSpace(authID) == "" {
		return 0
	}
	return m.outageGates().clearMatching(func(gateAuthID, _ string) bool {
		return gateAuthID == authID
	}, wakeOthers)
}

func (m *Manager) reconcileOutageHoldConfig(prevCfg, nextCfg *internalconfig.Config) {
	if m == nil || nextCfg == nil {
		return
	}
	var prevOutage internalconfig.OutageHoldConfig
	if prevCfg != nil {
		prevOutage = prevCfg.Routing.OutageHold
	}
	nextOutage := nextCfg.Routing.OutageHold
	if !nextOutage.IsEnabled() {
		m.outageGates().clearMatching(nil, true)
		return
	}
	// Collect auths whose provider is now disabled under outage-hold.
	if len(nextOutage.DisabledProviders) > 0 {
		m.mu.RLock()
		disabledAuths := make(map[string]struct{})
		for id, a := range m.auths {
			if a != nil && !nextOutage.IsEnabledForProvider(a.Provider) {
				disabledAuths[id] = struct{}{}
			}
		}
		m.mu.RUnlock()
		if len(disabledAuths) > 0 {
			m.outageGates().clearMatching(func(gateAuthID, _ string) bool {
				_, ok := disabledAuths[gateAuthID]
				return ok
			}, true)
		}
	}
	if prevOutage.MaxBackoff != nextOutage.MaxBackoff {
		m.outageGates().clampMax(m.outageGateMaxDuration(), time.Now())
	}
}

func (s *outageGates) gate(key string) *outageGate {
	g := s.gates[key]
	if g == nil {
		g = &outageGate{changed: make(chan struct{})}
		s.gates[key] = g
	}
	return g
}

func (s *outageGates) newTicket() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ticket++
	return s.ticket
}

// outageAdmission is what a request does next: go now (as the probe, if
// probe), or wait until changed fires or wait passes.
type outageAdmission struct {
	dispatch bool
	probe    bool
	wait     time.Duration
	changed  <-chan struct{}
}

func (s *outageGates) admit(key string, ticket uint64, now time.Time) outageAdmission {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate(key)
	if g.interval == 0 {
		g.drop(ticket)
		return outageAdmission{dispatch: true}
	}
	if !slices.Contains(g.waiting, ticket) {
		g.waiting = append(g.waiting, ticket)
	}
	if g.probing || g.waiting[0] != ticket {
		return outageAdmission{wait: outageGateMax, changed: g.changed}
	}
	if now.Before(g.nextAt) {
		return outageAdmission{wait: g.nextAt.Sub(now), changed: g.changed}
	}
	g.drop(ticket)
	g.probing = true
	return outageAdmission{dispatch: true, probe: true}
}

// failed records an outage error and rotates the request to the back of the
// wait queue so one failing request cannot starve other waiting requests. A
// request that went out while the gate was open only closes it; requests sent
// before the gate closed do not count as refused probes.
func (s *outageGates) failed(key string, ticket uint64, probe bool, now time.Time) (interval time.Duration, waiting int) {
	return s.failedWithMax(key, ticket, probe, now, outageGateMax)
}

func (s *outageGates) failedWithMax(key string, ticket uint64, probe bool, now time.Time, maxBackoff time.Duration) (interval time.Duration, waiting int) {
	if maxBackoff <= 0 {
		maxBackoff = outageGateMax
	}
	if maxBackoff < outageGateFirst {
		maxBackoff = outageGateFirst
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate(key)
	switch {
	case probe:
		g.probing = false
		g.interval = min(max(2*g.interval, outageGateFirst), maxBackoff)
		g.nextAt = now.Add(g.interval)
	case g.interval == 0:
		g.interval = min(outageGateFirst, maxBackoff)
		g.nextAt = now.Add(g.interval)
	}
	g.drop(ticket)
	if ticket != 0 {
		g.waiting = append(g.waiting, ticket)
	}
	g.broadcast()
	return g.interval, len(g.waiting)
}

// failedNoWait records an outage error without enqueueing a waiter, used when
// the caller will immediately try another credential before waiting.
func (s *outageGates) failedNoWait(key string, probe bool, now time.Time) (interval time.Duration, waiting int) {
	return s.failedWithMax(key, 0, probe, now, outageGateMax)
}

func (s *outageGates) failedNoWaitWithMax(key string, probe bool, now time.Time, maxBackoff time.Duration) (interval time.Duration, waiting int) {
	return s.failedWithMax(key, 0, probe, now, maxBackoff)
}

// tryAdmitNow claims an immediate dispatch slot on key if the gate is open or
// ready to send a probe with nobody ahead in line. Otherwise it returns
// dispatch=false so the caller can try another credential instead of waiting.
func (s *outageGates) tryAdmitNow(key string, now time.Time) (dispatch, probe bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate(key)
	if g.interval == 0 {
		return true, false
	}
	if !g.probing && len(g.waiting) == 0 && !now.Before(g.nextAt) {
		g.probing = true
		return true, true
	}
	return false, false
}

// admitAny checks whether any gate in keys can admit ticket now; otherwise it
// enqueues ticket on every gate in keys and returns the earliest wait and
// change channels across all of them.
func (s *outageGates) admitAny(keys []string, ticket uint64, now time.Time) (readyKey string, dispatch, probe bool, wait time.Duration, changed []<-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		g := s.gate(key)
		if g.interval == 0 {
			for _, other := range keys {
				og := s.gate(other)
				if og.drop(ticket) && other != key {
					og.broadcast()
				}
			}
			return key, true, false, 0, nil
		}
	}
	minWait := outageGateMax
	changed = make([]<-chan struct{}, 0, len(keys))
	for _, key := range keys {
		g := s.gate(key)
		if !slices.Contains(g.waiting, ticket) {
			g.waiting = append(g.waiting, ticket)
		}
		if !g.probing && g.waiting[0] == ticket {
			if !now.Before(g.nextAt) {
				for _, other := range keys {
					og := s.gate(other)
					if og.drop(ticket) && other != key {
						og.broadcast()
					}
				}
				g.probing = true
				return key, true, true, 0, nil
			}
			if w := g.nextAt.Sub(now); w < minWait {
				minWait = w
			}
		}
		changed = append(changed, g.changed)
	}
	return "", false, false, minWait, changed
}

// leftAll removes ticket from every gate in keys and wakes waiters on any gate
// where ticket was present.
func (s *outageGates) leftAll(keys []string, ticket uint64) {
	if ticket == 0 || len(keys) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		g := s.gate(key)
		if g.drop(ticket) {
			g.broadcast()
		}
	}
}

// answered records that the upstream answered a probe: the wait halves, and
// the gate opens once it is below a second.
func (s *outageGates) answered(key string, probe bool, now time.Time) (interval time.Duration, waiting int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate(key)
	if !probe {
		return g.interval, len(g.waiting)
	}
	g.probing = false
	g.interval /= 2
	if g.interval < time.Second {
		g.interval = 0
	} else {
		g.nextAt = now.Add(g.interval)
	}
	g.broadcast()
	return g.interval, len(g.waiting)
}

// left removes a request that stopped waiting or gave up its probe.
func (s *outageGates) left(key string, ticket uint64, probe bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.gate(key)
	g.drop(ticket)
	if probe {
		g.probing = false
	}
	g.broadcast()
}

// isOutageError reports whether err says the upstream is overloaded or
// unreachable rather than that the request or credential is at fault. A 429
// counts only for capacity: an exhausted quota belongs to the credential, and
// the credential pool handles it.
func isOutageError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, handoff.ErrFrozen) {
		return false
	}
	if IsRequestStopError(err) || isAntigravityTOSPoolPauseError(err) {
		return false
	}
	var classified interface{ RiskClass() string }
	if errors.As(err, &classified) {
		switch classified.RiskClass() {
		case "network_quarantine", "local_limit", "network_location", "fingerprint_429":
			return false
		}
	}
	switch status := statusCodeFromError(err); {
	case status == http.StatusRequestTimeout || status >= http.StatusInternalServerError:
		return true
	case status == http.StatusTooManyRequests:
		return strings.Contains(err.Error(), "CAPACITY_EXHAUSTED")
	case status != 0:
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func outageGateModel(opts cliproxyexecutor.Options) string {
	model, _ := opts.Metadata[cliproxyexecutor.RequestedModelMetadataKey].(string)
	return model
}

func outageGateKey(auth *Auth, opts cliproxyexecutor.Options) string {
	return auth.ID + "\x00" + outageGateModel(opts)
}

func outageLogText(err error) string {
	text := strings.Join(strings.Fields(err.Error()), " ")
	if len(text) > 160 {
		text = text[:160] + "…"
	}
	return text
}

type outageFailoverPassKey struct{}

// withOutageFailoverPass tells throughOutages not to wait on a closed or
// failing gate so the caller can fail over to another eligible credential
// first, and only wait once every eligible credential is in outage.
func withOutageFailoverPass(ctx context.Context) context.Context {
	return context.WithValue(ctx, outageFailoverPassKey{}, true)
}

func isOutageFailoverPass(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	pass, _ := ctx.Value(outageFailoverPassKey{}).(bool)
	return pass
}

type outagePreAdmittedKey struct{}

type outagePreAdmitted struct {
	key      string
	ticket   uint64
	probe    bool
	consumed bool
}

func withOutagePreAdmitted(ctx context.Context, admitted *outagePreAdmitted) context.Context {
	if admitted == nil {
		return ctx
	}
	return context.WithValue(ctx, outagePreAdmittedKey{}, admitted)
}

func outagePreAdmittedFromContext(ctx context.Context) *outagePreAdmitted {
	if ctx == nil {
		return nil
	}
	admitted, _ := ctx.Value(outagePreAdmittedKey{}).(*outagePreAdmitted)
	return admitted
}

// outageDeferredError is an internal signal returned by throughOutages when a
// credential's outage gate is closed or hit an outage error during a failover
// pass, allowing the conductor to try other eligible credentials before waiting.
type outageDeferredError struct {
	authID     string
	key        string
	cause      error
	dispatched bool
}

func (e *outageDeferredError) Error() string {
	if e == nil {
		return ""
	}
	if e.cause != nil {
		return e.cause.Error()
	}
	return "outage gate closed"
}

func (e *outageDeferredError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func isOutageDeferredError(err error) bool {
	var deferred *outageDeferredError
	return errors.As(err, &deferred) && deferred != nil
}

type outageDeferredTarget struct {
	authID string
	key    string
}

type outageReadyTarget struct {
	authID      string
	preAdmitted *outagePreAdmitted
}

func (r *outageReadyTarget) releaseIfUnused(gates *outageGates) {
	if r == nil || r.preAdmitted == nil || r.preAdmitted.consumed || gates == nil {
		return
	}
	r.preAdmitted.consumed = true
	if r.preAdmitted.probe {
		gates.left(r.preAdmitted.key, r.preAdmitted.ticket, true)
	}
}

func outageDeferredKeys(targets []outageDeferredTarget) []string {
	keys := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.key != "" {
			keys = append(keys, target.key)
		}
	}
	return keys
}

func appendOutageDeferredTarget(targets []outageDeferredTarget, authID, key string) []outageDeferredTarget {
	for i := range targets {
		if targets[i].authID == authID {
			targets[i].key = key
			return targets
		}
	}
	return append(targets, outageDeferredTarget{authID: authID, key: key})
}

func removeOutageDeferredTarget(targets []outageDeferredTarget, authID string) ([]outageDeferredTarget, string) {
	for i := range targets {
		if targets[i].authID == authID {
			removedKey := targets[i].key
			return append(targets[:i], targets[i+1:]...), removedKey
		}
	}
	return targets, ""
}

func waitOutageGateSignal(ctx context.Context, wait time.Duration, changed []<-chan struct{}) (timedOut bool, err error) {
	timer := time.NewTimer(min(wait, outageGateRecheck))
	defer timer.Stop()
	switch len(changed) {
	case 0:
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
			return true, nil
		}
	case 1:
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-changed[0]:
			return false, nil
		case <-timer.C:
			return true, nil
		}
	case 2:
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-changed[0]:
			return false, nil
		case <-changed[1]:
			return false, nil
		case <-timer.C:
			return true, nil
		}
	default:
		cases := make([]reflect.SelectCase, 0, len(changed)+2)
		cases = append(cases,
			reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())},
			reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(timer.C)},
		)
		for _, ch := range changed {
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ch)})
		}
		chosen, _, _ := reflect.Select(cases)
		if chosen == 0 {
			return false, ctx.Err()
		}
		return chosen == 1, nil
	}
}

// waitForOutageGate waits across all deferred credential gates until one admits
// ticket, ctx cancels, handoff freezes, or (when allowRecheck is true)
// outageGateRecheck elapses so the caller can check whether another credential
// became available.
func (m *Manager) waitForOutageGate(ctx context.Context, targets []outageDeferredTarget, ticket uint64, allowRecheck bool) (*outageReadyTarget, error) {
	if m == nil || len(targets) == 0 {
		return nil, nil
	}
	gates := m.outageGates()
	keys := outageDeferredKeys(targets)
	keyToAuth := make(map[string]string, len(targets))
	for _, target := range targets {
		keyToAuth[target.key] = target.authID
	}
	for {
		if handoff.Frozen() {
			gates.leftAll(keys, ticket)
			return nil, handoff.NoteFrozen(ctx)
		}
		epoch := gates.wakeEpoch.Load()
		readyKey, dispatch, probe, wait, changed := gates.admitAny(keys, ticket, time.Now())
		if dispatch {
			return &outageReadyTarget{
				authID: keyToAuth[readyKey],
				preAdmitted: &outagePreAdmitted{
					key:    readyKey,
					ticket: ticket,
					probe:  probe,
				},
			}, nil
		}
		recheckWake := allowRecheck && wait > outageGateRecheck
		timedOut, errWait := waitOutageGateSignal(ctx, wait, changed)
		if errWait != nil {
			gates.leftAll(keys, ticket)
			return nil, errWait
		}
		if handoff.Frozen() {
			gates.leftAll(keys, ticket)
			return nil, handoff.NoteFrozen(ctx)
		}
		epochChanged := gates.wakeEpoch.Load() != epoch
		if epochChanged {
			// A credential was added, enabled, disabled, removed, reset, or
			// outage-hold config changed. Return to re-evaluate immediately.
			if allowRecheck {
				return nil, nil
			}
			activeTargets := make([]outageDeferredTarget, 0, len(targets))
			for _, target := range targets {
				if m.isAuthAvailableForOutageWait(target.authID) {
					activeTargets = append(activeTargets, target)
					continue
				}
				if target.key != "" {
					gates.left(target.key, ticket, false)
				}
			}
			if len(activeTargets) == 0 {
				return nil, nil
			}
			targets = activeTargets
			keys = outageDeferredKeys(targets)
		}
		if timedOut && recheckWake {
			return nil, nil
		}
	}
}

// outageFailoverLoop coordinates multi-credential failover with outage holding
// inside executeMixedOnce and executeStreamMixedOnce: every eligible credential
// is tried before waiting, and waiting spans all deferred credentials so the
// first one to recover (or any newly available credential) serves the request.
type outageFailoverLoop struct {
	enabled        bool
	gates          *outageGates
	ticket         uint64
	deferred       []outageDeferredTarget
	permanentTried map[string]struct{}
	activeReady    *outageReadyTarget
}

func newOutageFailoverLoop(m *Manager, ctx context.Context, homeMode bool, initialTried map[string]struct{}) *outageFailoverLoop {
	enabled := m != nil && !homeMode && holdsThroughOutages(ctx) && m.OutageHoldEnabled()
	loop := &outageFailoverLoop{enabled: enabled}
	if !enabled {
		return loop
	}
	loop.gates = m.outageGates()
	loop.permanentTried = make(map[string]struct{}, len(initialTried)+4)
	for authID := range initialTried {
		loop.permanentTried[authID] = struct{}{}
	}
	return loop
}

func (l *outageFailoverLoop) cleanup() {
	if l == nil || !l.enabled {
		return
	}
	l.releaseActive()
	if l.ticket != 0 && len(l.deferred) > 0 {
		l.gates.leftAll(outageDeferredKeys(l.deferred), l.ticket)
	}
}

func (l *outageFailoverLoop) releaseActive() {
	if l == nil || l.activeReady == nil {
		return
	}
	l.activeReady.releaseIfUnused(l.gates)
	l.activeReady = nil
}

func (l *outageFailoverLoop) hasDeferred() bool {
	return l != nil && l.enabled && len(l.deferred) > 0
}

func (l *outageFailoverLoop) hasReady() bool {
	return l != nil && l.activeReady != nil
}

func (l *outageFailoverLoop) pruneUnavailable(m *Manager) {
	if l == nil || !l.enabled || m == nil || len(l.deferred) == 0 {
		return
	}
	kept := l.deferred[:0]
	for _, target := range l.deferred {
		if m.isAuthAvailableForOutageWait(target.authID) {
			kept = append(kept, target)
			continue
		}
		if l.ticket != 0 && target.key != "" {
			l.gates.left(target.key, l.ticket, false)
		}
	}
	l.deferred = kept
}

func (l *outageFailoverLoop) preparePick(pickOpts cliproxyexecutor.Options, tried map[string]struct{}) (cliproxyexecutor.Options, map[string]struct{}, *outageReadyTarget) {
	if l == nil || !l.enabled || l.activeReady == nil {
		return pickOpts, tried, nil
	}
	ready := l.activeReady
	pinnedOpts := pickOpts
	pinnedOpts.Metadata = cloneRequestMetadata(pickOpts.Metadata)
	pinnedOpts.Metadata[cliproxyexecutor.PinnedAuthMetadataKey] = ready.authID
	return pinnedOpts, l.permanentTried, ready
}

func syncPickedMetadata(dst, src map[string]any, keepOriginalPinned bool) map[string]any {
	if src == nil {
		return dst
	}
	if dst == nil {
		dst = make(map[string]any, len(src))
	}
	origPinned, hadOrigPinned := dst[cliproxyexecutor.PinnedAuthMetadataKey]
	clear(dst)
	maps.Copy(dst, src)
	if keepOriginalPinned {
		if hadOrigPinned {
			dst[cliproxyexecutor.PinnedAuthMetadataKey] = origPinned
		} else {
			delete(dst, cliproxyexecutor.PinnedAuthMetadataKey)
		}
	}
	return dst
}

// pickMixedWithOutageLoop selects the next credential while skipping auths whose
// outage gate is closed and not due for a probe whenever a healthy or probe-ready
// credential is available. If none is available (or strict session affinity pins
// to a closed credential), it falls back to normal picking so the request enters
// the outage wait queue cleanly.
func (m *Manager) pickMixedWithOutageLoop(ctx context.Context, providers []string, routeModel string, pickOpts *cliproxyexecutor.Options, tried map[string]struct{}, outageLoop *outageFailoverLoop) (*Auth, ProviderExecutor, string, *outageReadyTarget, error) {
	if outageLoop == nil || !outageLoop.enabled || outageLoop.hasReady() {
		pickCallOpts, pickTried, outageReady := outageLoop.preparePick(*pickOpts, tried)
		auth, executor, provider, errPick := m.pickNextMixedWithLazyDiscovery(ctx, providers, routeModel, pickCallOpts, pickTried)
		if errPick == nil && outageReady != nil {
			pickOpts.Metadata = syncPickedMetadata(pickOpts.Metadata, pickCallOpts.Metadata, true)
		}
		return auth, executor, provider, outageReady, errPick
	}
	if pinnedAuthIDFromMetadata(pickOpts.Metadata) == "" {
		if closed := m.outageGates().closedAuthIDs(outageGateModel(*pickOpts), time.Now()); len(closed) > 0 {
			avoidTried := make(map[string]struct{}, len(tried)+len(closed))
			maps.Copy(avoidTried, tried)
			addedClosed := false
			for authID := range closed {
				if _, already := avoidTried[authID]; !already {
					avoidTried[authID] = struct{}{}
					addedClosed = true
				}
			}
			if addedClosed {
				avoidOpts := *pickOpts
				avoidOpts.Metadata = cloneRequestMetadata(pickOpts.Metadata)
				if auth, executor, provider, errAvoid := m.pickNextMixedWithLazyDiscovery(ctx, providers, routeModel, avoidOpts, avoidTried); errAvoid == nil {
					pickOpts.Metadata = syncPickedMetadata(pickOpts.Metadata, avoidOpts.Metadata, false)
					return auth, executor, provider, nil, nil
				}
			}
		}
	}
	auth, executor, provider, errPick := m.pickNextMixedWithLazyDiscovery(ctx, providers, routeModel, *pickOpts, tried)
	return auth, executor, provider, nil, errPick
}

func (l *outageFailoverLoop) waitDeferred(ctx context.Context, m *Manager, allowRecheck bool) error {
	l.pruneUnavailable(m)
	if len(l.deferred) == 0 {
		return nil
	}
	if l.ticket == 0 {
		l.ticket = l.gates.newTicket()
	}
	ready, errWait := m.waitForOutageGate(ctx, l.deferred, l.ticket, allowRecheck)
	if errWait != nil {
		return errWait
	}
	l.activeReady = ready
	return nil
}

func (l *outageFailoverLoop) onPickFailed(ctx context.Context, m *Manager, ready *outageReadyTarget, errPick error, tried map[string]struct{}, allowRecheck bool) (retryLoop bool, err error) {
	if errors.Is(errPick, handoff.ErrFrozen) {
		l.releaseActive()
		return false, errPick
	}
	if l == nil || !l.enabled {
		return false, nil
	}
	if ready != nil {
		l.markPermanentFailure(ready.authID, tried)
		return true, nil
	}
	l.pruneUnavailable(m)
	if len(l.deferred) == 0 {
		return false, nil
	}
	if errWait := l.waitDeferred(ctx, m, allowRecheck); errWait != nil {
		return false, errWait
	}
	if !allowRecheck && !l.hasReady() {
		return false, nil
	}
	return true, nil
}

func (l *outageFailoverLoop) prepareDispatchContext(ctx context.Context, ready *outageReadyTarget) context.Context {
	if l == nil || !l.enabled {
		return ctx
	}
	if ready == nil && l.ticket != 0 && len(l.deferred) > 0 {
		l.gates.leftAll(outageDeferredKeys(l.deferred), l.ticket)
	}
	ctx = withOutageFailoverPass(ctx)
	if ready != nil {
		ctx = withOutagePreAdmitted(ctx, ready.preAdmitted)
	}
	return ctx
}

func (l *outageFailoverLoop) handleDeferredError(authID string, err error, attempted map[string]struct{}, lastAttemptedAuthID *string) bool {
	l.releaseActive()
	var deferred *outageDeferredError
	if l == nil || !l.enabled || !errors.As(err, &deferred) || deferred == nil {
		return false
	}
	if !deferred.dispatched {
		delete(attempted, authID)
		if lastAttemptedAuthID != nil && *lastAttemptedAuthID == authID {
			*lastAttemptedAuthID = ""
		}
	}
	l.deferred = appendOutageDeferredTarget(l.deferred, authID, deferred.key)
	return true
}

func (l *outageFailoverLoop) markPermanentFailure(authID string, tried map[string]struct{}) {
	l.releaseActive()
	if l == nil || !l.enabled || authID == "" {
		return
	}
	l.permanentTried[authID] = struct{}{}
	if tried != nil {
		tried[authID] = struct{}{}
	}
	var removedKey string
	l.deferred, removedKey = removeOutageDeferredTarget(l.deferred, authID)
	if removedKey != "" && l.ticket != 0 {
		l.gates.left(removedKey, l.ticket, false)
	}
}

// throughOutages runs dispatch for a request marked WithOutageHold, waiting
// out outage errors at the gate of its credential and model.
func throughOutages[T any](m *Manager, ctx context.Context, auth *Auth, opts cliproxyexecutor.Options, dispatch func(context.Context) (T, error)) (T, error) {
	var zero T
	gates := m.outageGates()
	key := outageGateKey(auth, opts)
	model, _ := opts.Metadata[cliproxyexecutor.RequestedModelMetadataKey].(string)

	if preAdmitted := outagePreAdmittedFromContext(ctx); preAdmitted != nil && preAdmitted.key == key && !preAdmitted.consumed {
		preAdmitted.consumed = true
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			if preAdmitted.probe {
				gates.left(key, preAdmitted.ticket, true)
			}
			return dispatch(ctx)
		}
		if handoff.Frozen() {
			if preAdmitted.probe {
				gates.left(key, preAdmitted.ticket, true)
			}
			return zero, handoff.NoteFrozen(ctx)
		}
		dispatchCtx := ctx
		if preAdmitted.probe {
			dispatchCtx = WithOutageProbe(ctx)
		}
		out, err := dispatch(dispatchCtx)
		if ctx.Err() != nil {
			if preAdmitted.probe {
				gates.left(key, preAdmitted.ticket, true)
			}
			return out, err
		}
		if !isOutageError(err) {
			if err == nil {
				interval, waiting := gates.answered(key, preAdmitted.probe, time.Now())
				if preAdmitted.probe {
					if interval == 0 {
						log.Infof("outage gate: %s on %s answers again; releasing %d waiting requests", model, auth.ID, waiting)
					} else {
						log.Infof("outage gate: %s on %s answered a probe; next waiting request in %s (%d waiting)", model, auth.ID, interval, waiting)
					}
				}
			} else if preAdmitted.probe {
				gates.left(key, preAdmitted.ticket, true)
			}
			return out, err
		}
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			if preAdmitted.probe {
				gates.left(key, preAdmitted.ticket, true)
			}
			return out, err
		}
		if res, ok := any(out).(*cliproxyexecutor.StreamResult); ok && res != nil && res.Chunks != nil {
			discardStreamChunks(res.Chunks)
		}
		now := time.Now()
		m.recordRetriedFailure(auth, opts, err, now)
		interval, waiting := gates.failedWithMax(key, preAdmitted.ticket, preAdmitted.probe, now, m.outageGateMaxDuration())
		log.Infof("outage gate: %s on %s failed (probe=%v: %s); next try in %s (%d waiting)", model, auth.ID, preAdmitted.probe, outageLogText(err), interval, waiting)
		return zero, &outageDeferredError{authID: auth.ID, key: key, cause: err, dispatched: true}
	}

	if isOutageFailoverPass(ctx) {
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			return dispatch(ctx)
		}
		if handoff.Frozen() {
			return zero, handoff.NoteFrozen(ctx)
		}
		dispatchNow, probe := gates.tryAdmitNow(key, time.Now())
		if !dispatchNow {
			return zero, &outageDeferredError{authID: auth.ID, key: key, dispatched: false}
		}
		dispatchCtx := ctx
		if probe {
			dispatchCtx = WithOutageProbe(ctx)
		}
		out, err := dispatch(dispatchCtx)
		if ctx.Err() != nil {
			if probe {
				gates.left(key, 0, true)
			}
			return out, err
		}
		if !isOutageError(err) {
			if err == nil {
				interval, waiting := gates.answered(key, probe, time.Now())
				if probe {
					if interval == 0 {
						log.Infof("outage gate: %s on %s answers again; releasing %d waiting requests", model, auth.ID, waiting)
					} else {
						log.Infof("outage gate: %s on %s answered a probe; next waiting request in %s (%d waiting)", model, auth.ID, interval, waiting)
					}
				}
			} else if probe {
				gates.left(key, 0, true)
			}
			return out, err
		}
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			if probe {
				gates.left(key, 0, true)
			}
			return out, err
		}
		if res, ok := any(out).(*cliproxyexecutor.StreamResult); ok && res != nil && res.Chunks != nil {
			discardStreamChunks(res.Chunks)
		}
		now := time.Now()
		m.recordRetriedFailure(auth, opts, err, now)
		interval, waiting := gates.failedNoWaitWithMax(key, probe, now, m.outageGateMaxDuration())
		log.Infof("outage gate: %s on %s failed (probe=%v: %s); next try in %s (%d waiting)", model, auth.ID, probe, outageLogText(err), interval, waiting)
		return zero, &outageDeferredError{authID: auth.ID, key: key, cause: err, dispatched: true}
	}

	ticket := gates.newTicket()
	for {
		// A process that handed its work to a newer one sends nothing more;
		// the new process re-runs a request that has not answered yet.
		if handoff.Frozen() {
			gates.left(key, ticket, false)
			return zero, handoff.NoteFrozen(ctx)
		}
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			gates.left(key, ticket, false)
			return dispatch(ctx)
		}
		next := gates.admit(key, ticket, time.Now())
		if !next.dispatch {
			timer := time.NewTimer(min(next.wait, outageGateRecheck))
			select {
			case <-ctx.Done():
				timer.Stop()
				gates.left(key, ticket, false)
				return zero, ctx.Err()
			case <-next.changed:
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		dispatchCtx := ctx
		if next.probe {
			dispatchCtx = WithOutageProbe(ctx)
		}
		out, err := dispatch(dispatchCtx)
		if ctx.Err() != nil {
			if next.probe {
				gates.left(key, ticket, true)
			}
			return out, err
		}
		if !isOutageError(err) {
			if err == nil {
				interval, waiting := gates.answered(key, next.probe, time.Now())
				if next.probe {
					if interval == 0 {
						log.Infof("outage gate: %s on %s answers again; releasing %d waiting requests", model, auth.ID, waiting)
					} else {
						log.Infof("outage gate: %s on %s answered a probe; next waiting request in %s (%d waiting)", model, auth.ID, interval, waiting)
					}
				}
			} else if next.probe {
				gates.left(key, ticket, true)
			}
			return out, err
		}
		if !m.OutageHoldEnabledForProvider(auth.Provider) {
			if next.probe {
				gates.left(key, ticket, true)
			}
			return out, err
		}
		if res, ok := any(out).(*cliproxyexecutor.StreamResult); ok && res != nil && res.Chunks != nil {
			discardStreamChunks(res.Chunks)
		}
		now := time.Now()
		m.recordRetriedFailure(auth, opts, err, now)
		interval, waiting := gates.failedWithMax(key, ticket, next.probe, now, m.outageGateMaxDuration())
		log.Infof("outage gate: %s on %s failed (probe=%v: %s); next try in %s (%d waiting)", model, auth.ID, next.probe, outageLogText(err), interval, waiting)
	}
}

// SetOutageGateTimingForTest shortens the gate's waits; it returns a restore
// function.
func SetOutageGateTimingForTest(first, maxWait time.Duration) (restore func()) {
	prevFirst, prevMax := outageGateFirst, outageGateMax
	outageGateFirst, outageGateMax = first, maxWait
	return func() { outageGateFirst, outageGateMax = prevFirst, prevMax }
}

// OutageBackoffView is a gate that is not open: a credential and model whose
// held requests wait for the upstream to answer again.
type OutageBackoffView struct {
	AuthIndex string `json:"auth_index"`
	Model     string `json:"model"`
	// IntervalMs is the current wait between probes.
	IntervalMs int64 `json:"interval_ms"`
	// NextRetryInMs is the time until the next probe may start; 0 while a
	// probe is out.
	NextRetryInMs int64 `json:"next_retry_in_ms"`
	// Waiting counts the requests held for this credential and model.
	Waiting int  `json:"waiting"`
	Probing bool `json:"probing"`
}

// OutageBackoffs lists the gates that are not open and hold something back,
// ordered by credential and model.
func (m *Manager) OutageBackoffs(now time.Time) []OutageBackoffView {
	views := make([]OutageBackoffView, 0)
	if m == nil {
		return views
	}
	s := m.outageGates()
	s.mu.Lock()
	keys := make([]string, 0, len(s.gates))
	for key, g := range s.gates {
		// A gate still easing off after the outage, with nobody waiting and
		// no try due, holds nothing back.
		if g.interval > 0 && (len(g.waiting) > 0 || g.probing || g.nextAt.After(now)) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	authIDs := make([]string, 0, len(keys))
	for _, key := range keys {
		g := s.gates[key]
		authID, model, _ := strings.Cut(key, "\x00")
		view := OutageBackoffView{
			Model:      model,
			IntervalMs: g.interval.Milliseconds(),
			Waiting:    len(g.waiting),
			Probing:    g.probing,
		}
		if !g.probing && g.nextAt.After(now) {
			view.NextRetryInMs = g.nextAt.Sub(now).Milliseconds()
		}
		views = append(views, view)
		authIDs = append(authIDs, authID)
	}
	s.mu.Unlock()
	// The panel names credentials by index; resolve outside the gate lock.
	for i, authID := range authIDs {
		if auth, ok := m.GetByID(authID); ok && auth != nil {
			views[i].AuthIndex = auth.EnsureIndex()
		}
	}
	return views
}
