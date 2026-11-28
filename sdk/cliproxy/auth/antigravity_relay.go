package auth

import (
	"context"
	"net/http"
	"slices"
	"strings"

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
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: gateModel}}
	return throughOutages(m, ctx, auth, opts, func(callCtx context.Context) (*http.Response, error) {
		current := auth
		if latest, okLatest := m.GetByID(auth.ID); okLatest && latest != nil {
			current = latest
		}
		return relay.Relay(m.withExecutionAuthRefresh(callCtx, executionAuthRefreshOptions{}), current, req)
	})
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
