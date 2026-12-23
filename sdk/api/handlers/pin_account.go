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

	// AuthIDResponseHeader identifies the upstream credential auth ID that served
	// a proxy request.
	AuthIDResponseHeader = logging.CLIProxyAuthIDHeader
)

// PinnedAuthIDFromContext returns the strict pinned auth ID stored on ctx, if any.
func PinnedAuthIDFromContext(ctx context.Context) string {
	return pinnedAuthIDFromContext(ctx)
}

// StripAccountPreferenceHeaders removes client-to-proxy account preference
// headers so they are never forwarded upstream.
func StripAccountPreferenceHeaders(headers http.Header) {
	if len(headers) == 0 {
		return
	}
	headers.Del(PreferredAccountHeader)
	headers.Del(PinAccountHeader)
	for key := range headers {
		if strings.EqualFold(key, PreferredAccountHeader) || strings.EqualFold(key, PinAccountHeader) {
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
// resolves any X-CLIProxy-Preferred-Account / X-CLIProxy-Pin-Account hint
// within providers and sets PreferredAuthMetadataKey for soft account affinity.
// Unknown or disabled accounts are ignored so normal routing proceeds.
func (h *BaseAPIHandler) resolveClientPreferredForExecution(ctx context.Context, providers []string, meta map[string]any, optsHeaders http.Header) {
	want := accountPreferenceHeaderFromContext(ctx, optsHeaders)
	StripAccountPreferenceHeaders(optsHeaders)
	if want == "" || h == nil || h.AuthManager == nil || meta == nil {
		return
	}
	if pinnedAuthIDFromMeta(meta) != "" {
		return
	}
	if resolved, ok := h.AuthManager.ResolvePreferredAuthID(peerScopeAwareContext(ctx), want, providers...); ok && resolved != "" {
		meta[coreexecutor.PreferredAuthMetadataKey] = resolved
	}
}
