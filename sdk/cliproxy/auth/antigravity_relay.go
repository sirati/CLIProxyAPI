package auth

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const antigravityRelayProvider = "antigravity"

// RelayRequest is one Cloud Code call of the official Antigravity CLI. The
// relay sends it on unchanged except for the Authorization header.
type RelayRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	// RPC is the v1internal method, for example "streamGenerateContent";
	// empty for the userinfo call.
	RPC string
	// Model is the model the call names, if any.
	Model string
	// ReportFailure receives an upstream error answer that the executor has
	// classified while passing it on to the client unchanged. Manager.Relay
	// sets it; it records terminal account errors on the credential.
	ReportFailure func(ctx context.Context, err error)
}

// RelayExecutor sends relay requests with a credential's real access token.
// It returns upstream 5xx answers and connection failures as errors, so the
// caller can wait them out, and every other answer as the response.
type RelayExecutor interface {
	Relay(ctx context.Context, auth *Auth, req RelayRequest) (*http.Response, error)
}

// Relay sends req upstream on auth. Until the upstream answers with anything
// but an outage it waits at the outage gate of the credential and model, one
// probe at a time; nothing has reached the client then, so sending again is
// safe. The returned response has not been read.
//
// A credential that a terminal account error (TOS_VIOLATION or
// VALIDATION_REQUIRED) disabled is refused with 403 without contacting the
// upstream. Such an error in a relayed answer disables the credential the way
// it does for an executed request.
func (m *Manager) Relay(ctx context.Context, auth *Auth, req RelayRequest) (*http.Response, error) {
	if m == nil {
		return nil, &Error{Code: "provider_not_found", Message: "manager is nil"}
	}
	if auth == nil {
		return nil, &Error{Code: "auth_not_found", Message: "auth is nil"}
	}
	relay, ok := m.executorFor(executorKeyFromAuth(auth)).(RelayExecutor)
	if !ok || relay == nil {
		return nil, &Error{Code: "not_supported", Message: "executor does not support the Antigravity relay", HTTPStatus: http.StatusServiceUnavailable}
	}
	gateModel := strings.TrimSpace(req.Model)
	if gateModel == "" {
		gateModel = "relay:" + req.RPC
		if req.RPC == "" {
			gateModel = "relay:userinfo"
		}
	}
	if latest, okLatest := m.GetByID(auth.ID); okLatest && hasTerminalAccountSuspension(latest) {
		return nil, newAntigravityRelaySuspendedError(latest)
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: gateModel}}
	return throughOutages(m, ctx, auth, opts, func(callCtx context.Context) (*http.Response, error) {
		current := auth
		if latest, okLatest := m.GetByID(auth.ID); okLatest && latest != nil {
			current = latest
		}
		if hasTerminalAccountSuspension(current) {
			return nil, newAntigravityRelaySuspendedError(current)
		}
		var mu sync.Mutex
		refreshCtx := m.withExecutionAuthRefresh(callCtx, executionAuthRefreshOptions{onAuthUpdated: func(updated *Auth) {
			mu.Lock()
			current = updated
			mu.Unlock()
		}})
		attempt := req
		attempt.ReportFailure = func(reportCtx context.Context, err error) {
			mu.Lock()
			used := current
			mu.Unlock()
			m.recordRelayFailure(reportCtx, used, req.Model, err)
		}
		return relay.Relay(refreshCtx, current, attempt)
	})
}

// recordRelayFailure records a terminal account error from a relayed answer
// on the credential that served it, like an executed request's result: the
// credential is disabled, the reason, appeal or validation link and trace are
// persisted, and its background calls stop. Other failures leave the
// credential as it is, since the relay neither rotates nor retries.
func (m *Manager) recordRelayFailure(ctx context.Context, auth *Auth, model string, err error) {
	if m == nil || auth == nil || err == nil {
		return
	}
	resultErr := resultErrorFromError(err)
	if !isTerminalAccountResultError(resultErr) {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.MarkResult(context.WithoutCancel(ctx), Result{
		AuthID:            auth.ID,
		Provider:          auth.Provider,
		Model:             strings.TrimSpace(model),
		Success:           false,
		Error:             resultErr,
		CredentialScope:   isCredentialScopedError(err),
		RefreshToken:      authRefreshToken(auth),
		CredentialVersion: auth.CredentialVersion,
		RegistrationEpoch: auth.RegistrationEpoch,
	})
}

// antigravityRelaySuspendedError refuses a relay call for a credential that a
// terminal account error disabled. It never reaches the upstream.
type antigravityRelaySuspendedError struct{ message string }

func (e *antigravityRelaySuspendedError) Error() string       { return e.message }
func (e *antigravityRelaySuspendedError) StatusCode() int     { return http.StatusForbidden }
func (e *antigravityRelaySuspendedError) IsRequestStop() bool { return true }

func newAntigravityRelaySuspendedError(auth *Auth) error {
	reason := authMetadataString(auth, TerminalReasonMetadataKey)
	if reason == "" {
		reason = strings.ToLower(strings.TrimSpace(auth.StatusMessage))
	}
	if reason == "" && auth.LastError != nil {
		reason = strings.ToLower(strings.TrimSpace(auth.LastError.Code))
	}
	if reason == "validation_required" {
		message := "Google asks to validate this Antigravity account (VALIDATION_REQUIRED), so the proxy disabled its credential and sends no more calls for it."
		if link := authMetadataString(auth, "validation_url"); link != "" {
			message += " Validate the account at " + link + "."
		}
		return &antigravityRelaySuspendedError{message: message + " An operator must then re-enable the credential in the proxy."}
	}
	message := "Google suspended this Antigravity account (TOS_VIOLATION), so the proxy disabled its credential and sends no more calls for it."
	if link := authMetadataString(auth, "tos_appeal_url"); link != "" {
		message += " Appeal at " + link + "."
	}
	return &antigravityRelaySuspendedError{message: message + " An operator must re-enable the credential in the proxy after a successful appeal."}
}

// antigravityRelayOnlyError rejects a request that is not from the relay but
// would use an Antigravity credential while the relay reserves them for the
// official Antigravity CLI. It stops the request: no rotation, cooldown or
// retry.
type antigravityRelayOnlyError struct{ message string }

func (e *antigravityRelayOnlyError) Error() string       { return e.message }
func (e *antigravityRelayOnlyError) StatusCode() int     { return http.StatusForbidden }
func (e *antigravityRelayOnlyError) IsRequestStop() bool { return true }

func newAntigravityRelayOnlyError() error {
	return &antigravityRelayOnlyError{message: antigravityrelay.RejectMessage(antigravityrelay.Current().SupportedClientVersions)}
}

// withoutAntigravityForOtherClients drops Antigravity from the providers of a
// request while the relay reserves Antigravity credentials for the official
// CLI. A model that another provider also serves keeps that provider; one only
// Antigravity serves fails at once.
func withoutAntigravityForOtherClients(providers []string) ([]string, error) {
	if !antigravityrelay.BlocksOtherClients() || !slices.Contains(providers, antigravityRelayProvider) {
		return providers, nil
	}
	filtered := slices.DeleteFunc(slices.Clone(providers), func(p string) bool { return p == antigravityRelayProvider })
	if len(filtered) == 0 {
		return nil, newAntigravityRelayOnlyError()
	}
	return filtered, nil
}

// antigravityBlockedForOtherClients reports whether a direct HTTP request on
// auth must be refused because the relay reserves it for the official CLI.
func antigravityBlockedForOtherClients(auth *Auth) bool {
	return auth != nil && antigravityrelay.BlocksOtherClients() && strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider)
}

// antigravityRelayOwnsRefresh reports whether the proactive refresh loop must
// leave auth alone: while the relay is on, Antigravity tokens are refreshed
// only on demand, when a relayed call needs one.
func antigravityRelayOwnsRefresh(auth *Auth) bool {
	return auth != nil && antigravityrelay.Enabled() && strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider)
}

// RescheduleAutoRefresh re-evaluates the refresh schedule of every
// credential, for example after the relay was switched on or off.
func (m *Manager) RescheduleAutoRefresh() {
	if m == nil {
		return
	}
	m.mu.RLock()
	ids := make([]string, 0, len(m.auths))
	for id := range m.auths {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		m.queueRefreshReschedule(id)
	}
}
