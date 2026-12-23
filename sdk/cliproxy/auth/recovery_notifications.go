package auth

import (
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

const recoveryTicketTTL = 24 * time.Hour
const maxRecoveryTickets = 4096

type recoveryTicket struct {
	providers   []string
	model       string
	passthrough bool
	notBefore   time.Time
	fromAuthID  string
	expires     time.Time
}

// RecoveryStatus describes scheduling availability, not a successful upstream probe.
// It deliberately exposes no credential identity or secrets.
type RecoveryStatus struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	ExpiresAt time.Time  `json:"expires_at"`
	RetryAt   *time.Time `json:"retry_at,omitempty"`
}

type recoveryError struct {
	error
	id string
}

func (e *recoveryError) Unwrap() error { return e.error }
func (e *recoveryError) Error() string { return appendRecoveryMarker(e.error.Error(), e.id) }

// Headers preserves passthrough headers read by executionErrorMessage.
func (e *recoveryError) Headers() http.Header {
	var source interface{ Headers() http.Header }
	if errors.As(e.error, &source) {
		return source.Headers()
	}
	return nil
}

func (e *recoveryError) ResponseBody() []byte {
	var body interface{ ResponseBody() []byte }
	if errors.As(e.error, &body) && len(body.ResponseBody()) > 0 {
		return []byte(appendRecoveryMarker(string(body.ResponseBody()), e.id))
	}
	return nil
}

// RecoveryTicketID returns the opaque recovery ticket ID attached to err, or "".
func RecoveryTicketID(err error) string {
	var wrapped *recoveryError
	if errors.As(err, &wrapped) {
		return wrapped.id
	}
	return ""
}

// RecoveryMarker survives protocol-specific usage-limit error conversion.
func RecoveryMarker(err error) string {
	if id := RecoveryTicketID(err); id != "" {
		return " [cliproxy-recovery:" + id + "]"
	}
	return ""
}

func recoveryNotBefore(err error) time.Time {
	var delayed interface{ RecoveryNotBefore() time.Time }
	if errors.As(err, &delayed) && delayed != nil {
		return delayed.RecoveryNotBefore()
	}
	return time.Time{}
}

func recoverySourceAuthID(err error) string {
	var sourced interface{ RecoverySourceAuthID() string }
	if errors.As(err, &sourced) && sourced != nil {
		return sourced.RecoverySourceAuthID()
	}
	return ""
}

func appendRecoveryMarker(message, id string) string {
	marker := " [cliproxy-recovery:" + id + "]"
	if ojson.Valid(message) {
		doc := ojson.NewDocString(message)
		for _, path := range []string{"error.message", "message"} {
			if value := doc.Get(path); value.Type == ojson.String {
				if err := doc.Set(path, value.String()+marker); err == nil {
					return doc.String()
				}
			}
		}
	}
	return message + marker
}

// TrackRecovery attaches a bounded, opaque ticket only when a retryable failure
// leaves the requested route unavailable. The caller controls opt-in configuration.
func (m *Manager) TrackRecovery(err error, providers []string, model string) error {
	return m.trackRecovery(err, providers, model, false)
}

// TrackPassthroughRecovery attaches a recovery ticket for a raw passthrough route
// whose models are not tracked in the global model registry (for example the
// Antigravity relay).
func (m *Manager) TrackPassthroughRecovery(err error, providers []string, model string) error {
	return m.trackRecovery(err, providers, model, true)
}

func (m *Manager) trackRecovery(err error, providers []string, model string, passthrough bool) error {
	if m == nil || err == nil || len(providers) == 0 || IsTerminalAuthError(err) {
		return err
	}
	if RecoveryMarker(err) != "" {
		return err
	}
	status := statusCodeFromError(err)
	var authErr *Error
	selection := errors.As(err, &authErr) && (authErr.Code == "auth_unavailable" || authErr.Code == "auth_not_found")
	if !selection && status != 429 && status != 502 && status != 503 && status != 504 {
		return err
	}
	now := time.Now()
	ticket := recoveryTicket{
		providers:   append([]string(nil), providers...),
		model:       model,
		passthrough: passthrough,
		notBefore:   recoveryNotBefore(err),
		fromAuthID:  recoverySourceAuthID(err),
		expires:     now.Add(recoveryTicketTTL),
	}
	if ready, _ := m.routeRecovery(ticket, now); ready {
		return err
	}
	var bytes [12]byte
	if _, errRandom := rand.Read(bytes[:]); errRandom != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(bytes[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recoveryTickets == nil {
		m.recoveryTickets = make(map[string]recoveryTicket)
	}
	for key, existing := range m.recoveryTickets {
		if !existing.expires.After(now) {
			delete(m.recoveryTickets, key)
		}
	}
	if len(m.recoveryTickets) >= maxRecoveryTickets {
		return err
	}
	m.recoveryTickets[id] = ticket
	return &recoveryError{error: err, id: id}
}

// Recovery checks the same model support and availability rules as selection,
// without selecting a credential, reserving capacity, or issuing a model request.
func (m *Manager) Recovery(id string, now time.Time) (RecoveryStatus, bool) {
	if m == nil {
		return RecoveryStatus{}, false
	}
	m.mu.RLock()
	ticket, ok := m.recoveryTickets[id]
	m.mu.RUnlock()
	if !ok || !ticket.expires.After(now) {
		return RecoveryStatus{}, false
	}
	ready, retry := m.routeRecovery(ticket, now)
	status := RecoveryStatus{ID: id, State: "waiting", ExpiresAt: ticket.expires}
	if ready {
		status.State = "available"
	} else if !retry.IsZero() {
		status.RetryAt = &retry
	}
	return status, true
}

// EarliestPassthroughRecovery reports when the first cooling credential of a
// passthrough route becomes usable again. It returns false when a credential is
// already available or no cooling deadline is known.
func (m *Manager) EarliestPassthroughRecovery(providers []string, model string, now time.Time) (time.Time, bool) {
	if m == nil || len(providers) == 0 {
		return time.Time{}, false
	}
	ready, retry := m.routeRecovery(recoveryTicket{
		providers:   providers,
		model:       model,
		passthrough: true,
	}, now)
	if ready || retry.IsZero() || !retry.After(now) {
		return time.Time{}, false
	}
	return retry, true
}

func (m *Manager) routeRecovery(ticket recoveryTicket, now time.Time) (bool, time.Time) {
	var (
		earliest    time.Time
		sourceRetry time.Time
		anyReady    bool
		sourceReady bool
	)
	excludeZeroWeight := selectorExcludesZeroWeight(m.Selector())
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	reg := registry.GetGlobalRegistry()
	for _, auth := range m.List() {
		if isAuthDisabled(auth) {
			continue
		}
		if excludeZeroWeight && authWeight(auth) <= 0 {
			continue
		}
		match := false
		normAuthProv := canonicalSchedulingProvider(executorKeyFromAuth(auth))
		for _, provider := range ticket.providers {
			if auth.Provider == provider || (normAuthProv != "" && normAuthProv == canonicalSchedulingProvider(provider)) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		isAntigravity := normAuthProv == antigravityRelayProvider
		if ticket.passthrough {
			if isAntigravity && strings.TrimSpace(ticket.model) != "" {
				if supported, known := antigravityrelay.SupportsModel(auth.ID, ticket.model); known && !supported {
					continue
				}
			}
		} else if !m.authSupportsRouteModel(reg, auth, ticket.model) {
			continue
		}
		if isAntigravity {
			if qUntil, quarantined := antigravityAuthQuarantineUntil(auth, cfg, now); quarantined {
				if qUntil.After(now) && (earliest.IsZero() || qUntil.Before(earliest)) {
					earliest = qUntil
				}
				if ticket.fromAuthID != "" && auth.ID == ticket.fromAuthID {
					sourceRetry = qUntil
				}
				continue
			}
		}
		selectionModel := ticket.model
		if !ticket.passthrough {
			selectionModel = m.selectionModelForAuth(auth, ticket.model)
		}
		blocked, _, retry := isAuthBlockedForModel(auth, selectionModel, now)
		if !blocked && isAntigravity && strings.TrimSpace(selectionModel) != "" {
			if until, exhausted := antigravityrelay.ModelQuotaExhaustedUntil(auth.ID, selectionModel, now); exhausted {
				blocked = true
				retry = until
			}
		}
		if !blocked {
			anyReady = true
			if ticket.fromAuthID != "" && auth.ID == ticket.fromAuthID {
				sourceReady = true
			}
			continue
		}
		if retry.After(now) {
			if earliest.IsZero() || retry.Before(earliest) {
				earliest = retry
			}
			if ticket.fromAuthID != "" && auth.ID == ticket.fromAuthID {
				sourceRetry = retry
			}
		}
	}
	if ticket.notBefore.After(now) {
		if sourceReady {
			return true, time.Time{}
		}
		waitUntil := ticket.notBefore
		if !anyReady && earliest.After(waitUntil) {
			waitUntil = earliest
		}
		if !sourceRetry.IsZero() && sourceRetry.After(now) && sourceRetry.Before(waitUntil) {
			waitUntil = sourceRetry
		}
		return false, waitUntil
	}
	if anyReady {
		return true, time.Time{}
	}
	return false, earliest
}

// RecoveryNotificationsEnabled is false by default and on Home-managed instances,
// whose authoritative routing state lives in the control plane.
func (m *Manager) RecoveryNotificationsEnabled() bool {
	if m == nil {
		return false
	}
	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	return cfg != nil && cfg.Routing.RecoveryNotifications && !cfg.Home.Enabled
}
