package handlers

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"golang.org/x/net/context"
)

const (
	// PreferredAccountHeader hints a preferred upstream credential (matched by
	// auth ID, file name, auth index, case-insensitive email, or account_id) for
	// soft account affinity. When healthy and eligible, routing prefers it; when
	// cooling down, out of quota, disabled, or unknown, routing falls back normally.
	PreferredAccountHeader = "X-CLIProxy-Preferred-Account"

	// PinAccountHeader is a soft account-affinity alias for PreferredAccountHeader.
	PinAccountHeader = "X-CLIProxy-Pin-Account"

	// ParentSessionIDHeader hints the parent harness session ID (such as a Claude
	// session UUID or Codex thread ID) for soft account affinity when no explicit
	// preferred account header was resolved. Always stripped before upstream forwarding.
	ParentSessionIDHeader = "X-CLIProxy-Parent-Session-ID"

	// ProviderHeader strictly restricts a request to one provider family (for
	// example "claude" or "codex") so the proxy never cross-routes across
	// provider families. Always stripped before upstream forwarding.
	ProviderHeader = "X-CLIProxy-Provider"

	// AuthIDResponseHeader identifies the upstream credential auth ID that served
	// a proxy request.
	AuthIDResponseHeader = logging.CLIProxyAuthIDHeader
)

// PinnedAuthIDFromContext returns the strict pinned auth ID stored on ctx, if any.
func PinnedAuthIDFromContext(ctx context.Context) string {
	return pinnedAuthIDFromContext(ctx)
}

// RequestCallerScopeFromGin returns the normalized caller scope for ginCtx, or "".
func RequestCallerScopeFromGin(ginCtx *gin.Context) string {
	return RequestCallerScope(ginCtx)
}

// StripAccountPreferenceHeaders removes client-to-proxy account preference
// headers so they are never forwarded upstream.
func StripAccountPreferenceHeaders(headers http.Header) {
	if len(headers) == 0 {
		return
	}
	headers.Del(PreferredAccountHeader)
	headers.Del(PinAccountHeader)
	headers.Del(ParentSessionIDHeader)
	headers.Del(ProviderHeader)
	for key := range headers {
		if strings.EqualFold(key, PreferredAccountHeader) ||
			strings.EqualFold(key, PinAccountHeader) ||
			strings.EqualFold(key, ParentSessionIDHeader) ||
			strings.EqualFold(key, ProviderHeader) {
			delete(headers, key)
		}
	}
}

func headerValueCaseInsensitive(headers http.Header, name string) string {
	if len(headers) == 0 {
		return ""
	}
	if v := strings.TrimSpace(headers.Get(name)); v != "" {
		return v
	}
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			if v := strings.TrimSpace(values[0]); v != "" {
				return v
			}
		}
	}
	return ""
}

// AccountPreferenceHeaderFromHeaders returns the client's preferred account
// hint from headers, checking X-CLIProxy-Preferred-Account before X-CLIProxy-Pin-Account.
func AccountPreferenceHeaderFromHeaders(headers http.Header) string {
	if v := headerValueCaseInsensitive(headers, PreferredAccountHeader); v != "" {
		return v
	}
	return headerValueCaseInsensitive(headers, PinAccountHeader)
}

// ParentSessionIDHeaderFromHeaders returns the client's parent session ID hint
// from headers, or "".
func ParentSessionIDHeaderFromHeaders(headers http.Header) string {
	return headerValueCaseInsensitive(headers, ParentSessionIDHeader)
}

// ProviderHeaderFromHeaders returns the client's strict provider isolation
// header value (lowercased), or "".
func ProviderHeaderFromHeaders(headers http.Header) string {
	return strings.ToLower(headerValueCaseInsensitive(headers, ProviderHeader))
}

// ProviderHeaderFromContext returns the client's strict provider isolation
// header from headers or the gin request on ctx, or "".
func ProviderHeaderFromContext(ctx context.Context, headers http.Header) string {
	if v := ProviderHeaderFromHeaders(headers); v != "" {
		return v
	}
	if ctx != nil {
		if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil && ginCtx.Request != nil {
			return ProviderHeaderFromHeaders(ginCtx.Request.Header)
		}
	}
	return ""
}

func accountPreferenceHeaderFromContext(ctx context.Context, headers http.Header) string {
	if v := AccountPreferenceHeaderFromHeaders(headers); v != "" {
		return v
	}
	if ctx != nil {
		if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil && ginCtx.Request != nil {
			return AccountPreferenceHeaderFromHeaders(ginCtx.Request.Header)
		}
	}
	return ""
}

func parentSessionIDHeaderFromContext(ctx context.Context, headers http.Header) string {
	if v := ParentSessionIDHeaderFromHeaders(headers); v != "" {
		return v
	}
	if ctx != nil {
		if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil && ginCtx.Request != nil {
			return ParentSessionIDHeaderFromHeaders(ginCtx.Request.Header)
		}
	}
	return ""
}

func peerScopeAwareContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	if coreauth.PeerScopeFromContext(ctx) != nil {
		return ctx
	}
	if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil && ginCtx.Request != nil {
		if scope := coreauth.PeerScopeFromContext(ginCtx.Request.Context()); scope != nil {
			return coreauth.WithPeerScope(ctx, scope)
		}
	}
	return ctx
}

func pinnedAuthIDFromMeta(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	raw, ok := meta[coreexecutor.PinnedAuthMetadataKey]
	if !ok || raw == nil {
		return ""
	}
	if s, ok := raw.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// resolveClientPreferredForExecution strips account-preference headers from
// optsHeaders and, when no strict PinnedAuthMetadataKey is already active,
// resolves any X-CLIProxy-Preferred-Account / X-CLIProxy-Pin-Account hint (or,
// failing that, X-CLIProxy-Parent-Session-ID scoped to the same caller) within
// providers and sets PreferredAuthMetadataKey for soft account affinity.
// Unknown or disabled accounts are ignored so normal routing proceeds.
func (h *BaseAPIHandler) resolveClientPreferredForExecution(ctx context.Context, providers []string, meta map[string]any, optsHeaders http.Header) {
	want := accountPreferenceHeaderFromContext(ctx, optsHeaders)
	parentSessionID := parentSessionIDHeaderFromContext(ctx, optsHeaders)
	StripAccountPreferenceHeaders(optsHeaders)
	if (want == "" && parentSessionID == "") || h == nil || h.AuthManager == nil || meta == nil {
		return
	}
	if len(providers) == 1 && strings.EqualFold(strings.TrimSpace(providers[0]), "local") {
		return
	}
	if pinnedAuthIDFromMeta(meta) != "" {
		return
	}
	scopedCtx := peerScopeAwareContext(ctx)
	if want != "" {
		if resolved, ok := h.AuthManager.ResolvePreferredAuthID(scopedCtx, want, providers...); ok && resolved != "" {
			meta[coreexecutor.PreferredAuthMetadataKey] = resolved
			return
		}
	}
	if parentSessionID != "" {
		callerScope := callerScopeFromMetadata(meta)
		if _, auth, ok := h.AuthManager.LookupSessionAffinityByRawID(scopedCtx, parentSessionID, callerScope, true, providers...); ok && auth != nil && strings.TrimSpace(auth.ID) != "" {
			meta[coreexecutor.PreferredAuthMetadataKey] = strings.TrimSpace(auth.ID)
		}
	}
}
