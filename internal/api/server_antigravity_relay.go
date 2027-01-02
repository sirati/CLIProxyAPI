package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/middleware"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
)

// The Antigravity relay lets the official Antigravity CLI (agy) run in
// Google-account mode against this proxy:
//
//	CLOUD_CODE_URL=http://<proxy>/agy/<instance>[/account/<account>][/model/<model>]
//	USER_INFO_OVERRIDE_URL=http://<proxy>/agy/<instance>[/account/<account>][/model/<model>]/oauth2/v2/userinfo
//
// agy authenticates with a relay token (relay.client-tokens) or, when none is
// configured, one of the proxy's client API keys. Each call becomes a
// passthrough request of the auth manager (Options.Passthrough), so it is
// routed like any other request: credential selection over every usable
// Antigravity credential, session affinity keyed by the instance, cooldowns,
// failover, the outage gate and the risk guards. The Antigravity executor
// forwards it with the selected credential's token.
//
// agy must never see a 401: it would refresh against Google with its
// placeholder refresh token and lose its session. Every refusal here is
// therefore a 403 (or a 429 or 5xx), never a 401.

const (
	antigravityRelayMaxInstanceLength = 128
	antigravityRelayMaxAccountLength  = 256
	antigravityRelayMaxMethodLength   = 64
)

func (s *Server) registerAntigravityRelayRoutes() {
	s.engine.POST("/v1internal:method", s.handleAntigravityRelay(antigravityrelay.APICloudCode))
	s.engine.POST("/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
	s.engine.GET("/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
	s.engine.GET("/oauth2/v2/userinfo", s.handleAntigravityRelay(antigravityrelay.APIUserinfo))
	for _, prefix := range []string{
		"/agy/:instance",
		"/agy/:instance/model/:model",
		"/agy/:instance/account/:account",
		"/agy/:instance/account/:account/model/:model",
		"/agy/:instance/model/:model/account/:account",
	} {
		s.engine.POST(prefix+"/v1internal:method", s.handleAntigravityRelay(antigravityrelay.APICloudCode))
		s.engine.POST(prefix+"/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
		s.engine.GET(prefix+"/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
		s.engine.GET(prefix+"/oauth2/v2/userinfo", s.handleAntigravityRelay(antigravityrelay.APIUserinfo))
		s.engine.GET(prefix+"/status", s.handleAntigravityRelayStatus)
	}
}

// isAntigravityRelayPath reports whether path is one of the relay routes.
func isAntigravityRelayPath(path string) bool {
	return strings.HasPrefix(path, "/v1internal:") || strings.HasPrefix(path, "/v1alpha:") ||
		path == "/oauth2/v2/userinfo" || strings.HasPrefix(path, "/agy/")
}

// antigravityRelayCallName returns the method of a v1internal or v1alpha path,
// the text after the colon of its last segment.
func antigravityRelayCallName(path, api string) (string, bool) {
	segment := path[strings.LastIndex(path, "/")+1:]
	method, found := strings.CutPrefix(segment, api+":")
	if !found || method == "" || len(method) > antigravityRelayMaxMethodLength {
		return "", false
	}
	for _, r := range method {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return "", false
		}
	}
	return method, true
}

func validAntigravityRelayInstance(instance string) bool {
	if len(instance) > antigravityRelayMaxInstanceLength {
		return false
	}
	for _, r := range instance {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

func validAntigravityRelayAccount(account string) bool {
	if len(account) == 0 || len(account) > antigravityRelayMaxAccountLength || strings.Contains(account, "..") {
		return false
	}
	for _, r := range account {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '@', r == '+', r == ':':
		default:
			return false
		}
	}
	return true
}

func (s *Server) resolveAntigravityRelayAccountHints(
	c *gin.Context,
	manager *coreauth.Manager,
	relayCfg config.AntigravityRelayConfig,
	urlAccount string,
	peerAuthenticated bool,
) (pinnedID, preferredID string, ok bool) {
	if peerPinned, exists := c.Get(peerPinnedAuthContextKey); exists {
		if id, okStr := peerPinned.(string); okStr && strings.TrimSpace(id) != "" {
			pinnedID = strings.TrimSpace(id)
		}
	}
	if want := strings.TrimSpace(relayCfg.Credential); want != "" && !peerAuthenticated {
		configured := antigravityRelayPinnedCredential(c.Request.Context(), manager, want)
		if configured == "" {
			log.Warnf("antigravity relay: configured credential %q is not an Antigravity credential", want)
			writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "The proxy's configured Antigravity credential is not available.")
			return "", "", false
		}
		if pinnedID != "" && pinnedID != configured {
			writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "The requested Antigravity account conflicts with the proxy's configured credential.")
			return "", "", false
		}
		pinnedID = configured
	}
	// Soft account affinity: prefer URL /account/<account>, then
	// X-CLIProxy-Preferred-Account, then X-CLIProxy-Pin-Account. Unknown or
	// disabled accounts are ignored so routing falls back normally.
	if pinnedID == "" {
		want := strings.TrimSpace(urlAccount)
		if want == "" {
			want = handlers.AccountPreferenceHeaderFromHeaders(c.Request.Header)
		}
		if want != "" {
			if resolved, found := manager.ResolvePreferredAuthID(c.Request.Context(), want, "antigravity"); found && resolved != "" {
				preferredID = resolved
			}
		}
	}
	return pinnedID, preferredID, true
}

type antigravityRelayStatusResponse struct {
	Instance   string `json:"instance"`
	Bound      bool   `json:"bound"`
	AuthID     string `json:"auth_id,omitempty"`
	AuthIndex  string `json:"auth_index,omitempty"`
	AuthName   string `json:"auth_name,omitempty"`
	Email      string `json:"email,omitempty"`
	LastUsedAt string `json:"last_used_at,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

func antigravityRelayAuthEmail(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if email, ok := auth.Metadata["email"].(string); ok && strings.TrimSpace(email) != "" {
			return strings.TrimSpace(email)
		}
	}
	if auth.Attributes != nil {
		if email := strings.TrimSpace(auth.Attributes["email"]); email != "" {
			return email
		}
		if email := strings.TrimSpace(auth.Attributes["account_email"]); email != "" {
			return email
		}
	}
	return ""
}

// handleAntigravityRelayStatus reports which Antigravity credential an instance
// (or optional cascade_id query) is currently bound to, using relay-token
// authentication without issuing any upstream Google call.
func (s *Server) handleAntigravityRelayStatus(c *gin.Context) {
	cfg := s.getConfig()
	if cfg == nil {
		closeUnconsumedRequestOnAbort(c)
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	relayCfg := cfg.Antigravity.Relay
	instance := c.Param("instance")
	hintModel := strings.TrimSpace(c.Param("model"))
	urlAccount := strings.TrimSpace(c.Param("account"))
	if !validAntigravityRelayInstance(instance) ||
		(hintModel != "" && !validAntigravityRelayInstance(hintModel)) ||
		(urlAccount != "" && !validAntigravityRelayAccount(urlAccount)) {
		closeUnconsumedRequestOnAbort(c)
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	principal := ""
	peerAuthenticated := false
	if inboundPeer, handled := s.tryAuthenticateInboundPeer(c, false); handled {
		if c.IsAborted() {
			return
		}
		principal = "peer:" + inboundPeer.ID
		peerAuthenticated = true
	} else {
		if !relayCfg.Enabled {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		var ok bool
		principal, ok = s.authenticateAntigravityRelay(c, relayCfg)
		if !ok {
			return
		}
	}
	manager := s.relayAuthManager()
	if manager == nil {
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy has no credential manager.")
		return
	}

	pinnedID, _, okHints := s.resolveAntigravityRelayAccountHints(c, manager, relayCfg, urlAccount, peerAuthenticated)
	if !okHints {
		return
	}
	var (
		authID     string
		lastUsedAt time.Time
		expiresAt  time.Time
	)
	sessionCacheID := "header:" + antigravityRelaySessionKey(principal, instance)
	if binding, found := manager.LookupSessionAffinityBinding(sessionCacheID); found && strings.TrimSpace(binding.AuthID) != "" {
		authID = strings.TrimSpace(binding.AuthID)
		lastUsedAt = binding.LastUsedAt
		expiresAt = binding.ExpiresAt
	}
	if authID == "" {
		authID = strings.TrimSpace(antigravityrelay.LookupSessionBinding(sessionCacheID))
	}
	if authID == "" {
		cascadeID := strings.TrimSpace(c.Query("cascade_id"))
		if cascadeID == "" {
			cascadeID = strings.TrimSpace(c.Query("conversation_id"))
		}
		if cascadeID != "" {
			authID = strings.TrimSpace(antigravityrelay.LookupConversationBindingByID(cascadeID))
		}
	}
	if authID == "" {
		authID = pinnedID
	}

	resp := antigravityRelayStatusResponse{
		Instance: instance,
	}
	if authID != "" {
		if auth, found := manager.GetByID(authID); found && auth != nil {
			if scope := coreauth.PeerScopeFromContext(c.Request.Context()); scope == nil || scope.AllowsAuth(auth) {
				resp.Bound = true
				resp.AuthID = auth.ID
				resp.AuthIndex = auth.EnsureIndex()
				if name := strings.TrimSpace(auth.FileName); name != "" {
					resp.AuthName = name
				} else {
					resp.AuthName = auth.ID
				}
				resp.Email = antigravityRelayAuthEmail(auth)
				if !lastUsedAt.IsZero() {
					resp.LastUsedAt = lastUsedAt.UTC().Format(time.RFC3339)
				}
				if !expiresAt.IsZero() {
					resp.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
				}
				logging.SetGinSelectedAuthID(c, auth.ID)
			}
		}
	}
	writeAntigravityRelayJSON(c, http.StatusOK, resp)
}

func (s *Server) handleAntigravityRelay(api string) gin.HandlerFunc {
	return func(c *gin.Context) {
		cfg := s.getConfig()
		if cfg == nil {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		relayCfg := cfg.Antigravity.Relay
		instance := c.Param("instance")
		hintModel := strings.TrimSpace(c.Param("model"))
		urlAccount := strings.TrimSpace(c.Param("account"))
		call := ""
		if api != antigravityrelay.APIUserinfo {
			var ok bool
			call, ok = antigravityRelayCallName(c.Request.URL.Path, api)
			if !ok {
				closeUnconsumedRequestOnAbort(c)
				c.AbortWithStatus(http.StatusNotFound)
				return
			}
		}
		if !validAntigravityRelayInstance(instance) ||
			(hintModel != "" && !validAntigravityRelayInstance(hintModel)) ||
			(urlAccount != "" && !validAntigravityRelayAccount(urlAccount)) {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatus(http.StatusNotFound)
			return
		}

		pin, private := c.Request.Context().Value(weeklyPin{}).(weeklyPin)
		principal := "weekly-" + instance
		peerAuthenticated := false
		if !private {
			if inboundPeer, handled := s.tryAuthenticateInboundPeer(c, false); handled {
				if c.IsAborted() {
					return
				}
				principal = "peer:" + inboundPeer.ID
				peerAuthenticated = true
			} else {
				if !relayCfg.Enabled {
					closeUnconsumedRequestOnAbort(c)
					c.AbortWithStatus(http.StatusNotFound)
					return
				}
				var ok bool
				principal, ok = s.authenticateAntigravityRelay(c, relayCfg)
				if !ok {
					return
				}
			}
		} else if !relayCfg.Enabled {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		versions := relayCfg.EffectiveSupportedClientVersions()
		// agy makes its userinfo call with Go's default user agent, so only the
		// Cloud Code and aicode calls are checked for the official client; the
		// relay token already authenticated userinfo.
		if userAgent := c.GetHeader("User-Agent"); !peerAuthenticated && api != antigravityrelay.APIUserinfo && !antigravityrelay.ClientAllowed(userAgent, versions) {
			log.Infof("antigravity relay: rejected client with user agent %q", userAgent)
			closeUnconsumedRequestOnAbort(c)
			writeAntigravityRelayBody(c, http.StatusForbidden, antigravityrelay.RejectBody(versions))
			return
		}

		body, errRead := io.ReadAll(c.Request.Body)
		if errRead != nil {
			status := http.StatusBadRequest
			var maxErr *http.MaxBytesError
			if errors.As(errRead, &maxErr) {
				status = http.StatusRequestEntityTooLarge
			}
			writeAntigravityRelayError(c, status, "INVALID_ARGUMENT", "The proxy could not read the request body.")
			return
		}
		manager := s.relayAuthManager()
		if manager == nil {
			writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy has no credential manager.")
			return
		}
		metadata := map[string]any{cliproxyexecutor.RequestPathMetadataKey: c.Request.URL.Path}
		var selectedCallbacks []func(string)
		if peerCB, ok := c.Get(peerSelectedCBContextKey); ok {
			if cb, okFn := peerCB.(func(string)); okFn && cb != nil {
				selectedCallbacks = append(selectedCallbacks, cb)
			}
		}
		if authIDCB := logging.GinSelectedAuthIDCallback(c); authIDCB != nil {
			selectedCallbacks = append(selectedCallbacks, authIDCB)
		}
		if len(selectedCallbacks) == 1 {
			metadata[cliproxyexecutor.SelectedAuthCallbackMetadataKey] = selectedCallbacks[0]
		} else if len(selectedCallbacks) > 1 {
			metadata[cliproxyexecutor.SelectedAuthCallbackMetadataKey] = func(authID string) {
				for _, cb := range selectedCallbacks {
					cb(authID)
				}
			}
		}

		pinnedAuthID, preferredAuthID, okHints := s.resolveAntigravityRelayAccountHints(c, manager, relayCfg, urlAccount, peerAuthenticated)
		if !okHints {
			return
		}
		if pinnedAuthID != "" {
			metadata[cliproxyexecutor.PinnedAuthMetadataKey] = pinnedAuthID
		} else if preferredAuthID != "" {
			metadata[cliproxyexecutor.PreferredAuthMetadataKey] = preferredAuthID
		}

		model := antigravityrelay.ExtractRequestModel(api, body)
		var cascadeID, rootCascadeID, sessionID string
		if len(body) > 0 && api != antigravityrelay.APIUserinfo {
			cascadeID, rootCascadeID, sessionID = antigravityrelay.ExtractConversationIDs(body)
		}
		if hintModel != "" {
			metadata[cliproxyexecutor.AntigravityStartupModelHintMetadataKey] = hintModel
		}
		if private {
			if antigravityrelay.GenerateMethod(call) && (pin.model == "" || model != pin.model) {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			pinnedAuthID = pin.id
			delete(metadata, cliproxyexecutor.PreferredAuthMetadataKey)
			metadata[cliproxyexecutor.PinnedAuthMetadataKey] = pin.id
			metadata[cliproxyexecutor.InternalRequestMetadataKey] = true
		}
		if pinnedAuthID != "" {
			logging.SetGinSelectedAuthID(c, pinnedAuthID)
		}
		stream := call == "streamGenerateContent" || strings.Contains(c.Request.URL.RawQuery, "alt=sse")

		var answerMu sync.Mutex
		answerStatus := http.StatusOK
		reqHeader := c.Request.Header.Clone()
		handlers.StripAccountPreferenceHeaders(reqHeader)
		pt := &cliproxyexecutor.PassthroughRequest{
			Method:        c.Request.Method,
			API:           api,
			Call:          call,
			RawQuery:      antigravityrelay.ForwardQuery(c.Request.URL.RawQuery),
			Header:        reqHeader,
			Body:          body,
			CascadeID:     cascadeID,
			RootCascadeID: rootCascadeID,
			SessionID:     sessionID,
			Response: func(status int, _ http.Header) {
				answerMu.Lock()
				answerStatus = status
				answerMu.Unlock()
			},
		}
		body = nil
		opts := cliproxyexecutor.Options{
			Stream:       stream,
			SourceFormat: sdktranslator.FromString("antigravity"),
			// The instance is the session's explicit identity: every call of one
			// agy process is routed to one credential (session affinity).
			Headers:     http.Header{"X-Session-Id": {antigravityRelaySessionKey(principal, instance)}},
			Metadata:    metadata,
			Passthrough: pt,
		}
		req := cliproxyexecutor.Request{Model: model, Format: sdktranslator.FromString("antigravity")}
		// agy cannot wait out an outage itself; when outage holding is enabled
		// for antigravity, the proxy holds its call.
		ctx := c.Request.Context()
		if manager.OutageHoldEnabledForProvider("antigravity") {
			ctx = coreauth.WithOutageHold(ctx)
		}
		status := func() int {
			answerMu.Lock()
			defer answerMu.Unlock()
			return answerStatus
		}

		if !stream {
			resp, errExec := manager.Execute(ctx, []string{"antigravity"}, req, opts)
			if errExec != nil {
				if ctx.Err() != nil {
					return
				}
				errExec = trackAntigravityRelayRecovery(manager, errExec, model)
				writeAntigravityRelayFailure(c, manager, errExec, model)
				return
			}
			writeAntigravityRelayHeaders(c, resp.Headers, status())
			if _, errWrite := c.Writer.Write(resp.Payload); errWrite != nil {
				log.Debugf("antigravity relay: write answer: %v", errWrite)
			}
			return
		}

		result, errExec := manager.ExecuteStream(ctx, []string{"antigravity"}, req, opts)
		if errExec != nil {
			if ctx.Err() != nil {
				return
			}
			errExec = trackAntigravityRelayRecovery(manager, errExec, model)
			writeAntigravityRelayFailure(c, manager, errExec, model)
			return
		}
		pt.Body = nil
		opts.Passthrough = nil
		respStatus := status()
		writeAntigravityRelayHeaders(c, result.Headers, respStatus)
		if respStatus >= http.StatusOK && respStatus < http.StatusBadRequest {
			middleware.ReleaseDeferredRequestBody(c)
		}
		flusher, _ := c.Writer.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		for chunk := range result.Chunks {
			if chunk.Err != nil {
				if ctx.Err() == nil {
					// A read error cut the stream short, or Google suspended the
					// account in an error frame agy has already received.
					log.Warnf("antigravity relay: stream of %s failed: %v", call, chunk.Err)
				}
				continue
			}
			if _, errWrite := c.Writer.Write(chunk.Payload); errWrite != nil {
				continue
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

// antigravityRelaySessionKey is the explicit session identity of an agy
// process: the instance from its URL, scoped by the relay token (or client
// key) it authenticates with. The bare routes form the instance "".
func antigravityRelaySessionKey(principal, instance string) string {
	return antigravityrelay.SessionKey(kvstore.HashKeyPart(principal)[:12], instance)
}

func (s *Server) relayAuthManager() *coreauth.Manager {
	if s == nil || s.handlers == nil {
		return nil
	}
	return s.handlers.AuthManager
}

// antigravityRelayPinnedCredential resolves a credential selector (auth ID,
// file name, auth index or email) to the ID of an Antigravity credential.
func antigravityRelayPinnedCredential(ctx context.Context, manager *coreauth.Manager, want string) string {
	id, ok := manager.ResolvePinnedAuthID(ctx, want, "antigravity")
	if !ok {
		return ""
	}
	return id
}

// authenticateAntigravityRelay checks the client's Bearer token: a relay token
// when relay.client-tokens is set, otherwise a client API key like the normal
// access middleware. It refuses with 403 instead of 401.
func (s *Server) authenticateAntigravityRelay(c *gin.Context, relayCfg config.AntigravityRelayConfig) (string, bool) {
	if tokens := relayCfg.EffectiveClientTokens(); len(tokens) > 0 {
		return authenticateAntigravityRelayToken(c, tokens)
	}
	if s.accessManager == nil {
		middleware.CaptureAuthenticatedRequestBody(c)
		return "", true
	}
	result, errAuth := s.accessManager.Authenticate(c.Request.Context(), c.Request)
	if errAuth != nil {
		closeUnconsumedRequestOnAbort(c)
		if errAuth.HTTPStatusCode() >= http.StatusInternalServerError {
			log.Errorf("antigravity relay: authentication error: %v", errAuth)
			writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy could not check the client API key.")
			return "", false
		}
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "The proxy does not accept this client API key.")
		return "", false
	}
	principal := ""
	if result != nil {
		principal = result.Principal
		c.Set("userApiKey", result.Principal)
		c.Set("accessProvider", result.Provider)
		if len(result.Metadata) > 0 {
			c.Set("accessMetadata", result.Metadata)
		}
		reqCtx := coreusage.WithAPIKey(c.Request.Context(), result.Principal)
		reqCtx = coreusage.WithAccessProvider(reqCtx, result.Provider)
		reqCtx = coreusage.WithIsNativeKey(reqCtx, coreusage.IsNativeAccessProvider(result.Provider))
		c.Request = c.Request.WithContext(reqCtx)
	}
	middleware.CaptureAuthenticatedRequestBody(c)
	return principal, !c.IsAborted()
}

// antigravityRelayTokenProvider names the access provider of relay tokens in
// usage records.
const antigravityRelayTokenProvider = "antigravity-relay-token"

// authenticateAntigravityRelayToken accepts only the configured relay tokens,
// so the main API keys never travel with agy (which also sends its token to
// Google's userinfo endpoint). The principal is a hash of the token: it scopes
// the session keys of different tokens without putting the token itself into
// usage records. Tokens are never logged.
func authenticateAntigravityRelayToken(c *gin.Context, tokens []string) (string, bool) {
	presented := relayBearerToken(c.GetHeader("Authorization"))
	matched := false
	for _, token := range tokens {
		// Compare against every token so the time taken does not tell which matched.
		if presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(token)) == 1 {
			matched = true
		}
	}
	if !matched {
		closeUnconsumedRequestOnAbort(c)
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "The proxy does not accept this client API key.")
		return "", false
	}
	principal := "relay-token:" + kvstore.HashKeyPart(presented)[:16]
	c.Set("userApiKey", principal)
	c.Set("accessProvider", antigravityRelayTokenProvider)
	reqCtx := coreusage.WithAPIKey(c.Request.Context(), principal)
	reqCtx = coreusage.WithAccessProvider(reqCtx, antigravityRelayTokenProvider)
	reqCtx = coreusage.WithIsNativeKey(reqCtx, false)
	c.Request = c.Request.WithContext(reqCtx)
	middleware.CaptureAuthenticatedRequestBody(c)
	return principal, !c.IsAborted()
}

// relayBearerToken returns the token of an "Authorization: Bearer <token>"
// header, or "".
func relayBearerToken(header string) string {
	scheme, token, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// writeAntigravityRelayHeaders writes the upstream answer's status and
// headers. The body is copied as it arrives, so its length is not known here.
func writeAntigravityRelayHeaders(c *gin.Context, header http.Header, status int) {
	antigravityrelay.CopyResponseHeaders(c.Writer.Header(), header)
	c.Writer.Header().Del("Content-Length")
	c.Writer.WriteHeader(status)
	c.Writer.WriteHeaderNow()
}

func trackAntigravityRelayRecovery(manager *coreauth.Manager, err error, model string) error {
	if manager == nil || err == nil || errors.Is(err, handoff.ErrFrozen) || !manager.RecoveryNotificationsEnabled() {
		return err
	}
	return manager.TrackPassthroughRecovery(err, []string{"antigravity"}, model)
}

func appendAntigravityRelayRecoveryMarker(header http.Header, body []byte, marker string) ([]byte, bool) {
	if marker == "" || len(body) == 0 {
		return body, false
	}
	decoded := body
	encoding := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
	case "gzip":
		gz, errOpen := gzip.NewReader(bytes.NewReader(body))
		if errOpen != nil {
			return body, false
		}
		raw, errRead := io.ReadAll(io.LimitReader(gz, 4<<20))
		errClose := gz.Close()
		if errRead != nil || errClose != nil {
			return body, false
		}
		decoded = raw
	default:
		return body, false
	}
	if !ojson.ValidBytes(decoded) {
		return body, false
	}
	doc := ojson.NewDoc(decoded)
	for _, path := range []string{"error.message", "message", "0.error.message", "0.message"} {
		if value := doc.Get(path); value.Type == ojson.String {
			if errSet := doc.Set(path, value.String()+marker); errSet == nil {
				return doc.Bytes(), true
			}
		}
	}
	return body, false
}

// antigravityRelayEarliestRecovery returns the pool's earliest recovery time for
// model when every credential is cooling down.
func antigravityRelayEarliestRecovery(manager *coreauth.Manager, err error, model string, now time.Time) (time.Time, bool) {
	if manager == nil {
		return time.Time{}, false
	}
	if id := coreauth.RecoveryTicketID(err); id != "" {
		if status, ok := manager.Recovery(id, now); ok && status.State == "waiting" && status.RetryAt != nil && status.RetryAt.After(now) {
			return *status.RetryAt, true
		}
	}
	return manager.EarliestPassthroughRecovery([]string{"antigravity"}, model, now)
}

func antigravityRelayUpstreamRetryAfter(upstream cliproxyexecutor.UpstreamResponseError) time.Duration {
	if hinted, ok := upstream.(interface{ RetryAfter() *time.Duration }); ok && hinted != nil {
		if d := hinted.RetryAfter(); d != nil && *d > 0 {
			return *d
		}
	}
	if err, ok := upstream.(error); ok {
		var hinted interface{ RetryAfter() *time.Duration }
		if errors.As(err, &hinted) {
			if d := hinted.RetryAfter(); d != nil && *d > 0 {
				return *d
			}
		}
	}
	return 0
}

// writeAntigravityRelayFailure answers a call no credential completed. An
// upstream answer is passed on as it was sent, except a 401: agy would then
// refresh its placeholder login and lose its session, so it becomes a 403.
// When all credentials are cooling on a quota 429 and another credential
// recovers sooner than the last failed account's reset window, the answer
// carries the pool's earlier recovery timestamp so clients resume on time.
func writeAntigravityRelayFailure(c *gin.Context, manager *coreauth.Manager, err error, model string) {
	if errors.Is(err, handoff.ErrFrozen) {
		// The handoff re-runs the call in the new process and drops this answer.
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy is restarting.")
		return
	}
	var upstream cliproxyexecutor.UpstreamResponseError
	if errors.As(err, &upstream) {
		status, header, body := upstream.UpstreamResponse()
		if status == http.StatusUnauthorized {
			log.Warn("antigravity relay: Cloud Code rejects the proxy's credential even after a refresh")
			writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "Cloud Code rejects the proxy's Antigravity credential even after a token refresh. Sign in again in the proxy.")
			return
		}
		if status == http.StatusTooManyRequests && !coreauth.IsRequestStopError(err) {
			now := time.Now()
			if earliest, ok := antigravityRelayEarliestRecovery(manager, err, model, now); ok {
				upstreamWait := antigravityRelayUpstreamRetryAfter(upstream)
				if upstreamWait > earliest.Sub(now)+2*time.Second {
					writeAntigravityRelayExhausted(c, err, model, earliest)
					return
				}
			}
		}
		if marker := coreauth.RecoveryMarker(err); marker != "" && (status == http.StatusTooManyRequests || status >= http.StatusInternalServerError) {
			if annotated, modified := appendAntigravityRelayRecoveryMarker(header, body, marker); modified {
				body = annotated
				header.Del("Content-Encoding")
			}
		}
		antigravityrelay.CopyResponseHeaders(c.Writer.Header(), header)
		c.Writer.Header().Del("Content-Length")
		c.Abort()
		c.Data(status, header.Get("Content-Type"), body)
		return
	}
	status := 0
	var coder interface{ StatusCode() int }
	if errors.As(err, &coder) {
		status = coder.StatusCode()
	}
	var authErr *coreauth.Error
	if status == 0 && errors.As(err, &authErr) && authErr != nil && (authErr.Code == "auth_not_found" || authErr.Code == "auth_unavailable") {
		// No credential is left to try: every one is disabled or refused.
		status = http.StatusForbidden
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "Cloud Code did not answer in time.")
	case status == http.StatusTooManyRequests:
		writeAntigravityRelayExhausted(c, err, model, time.Time{})
	case status == http.StatusBadRequest:
		writeAntigravityRelayError(c, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
	case status == http.StatusNotFound:
		writeAntigravityRelayError(c, http.StatusNotFound, "NOT_FOUND", err.Error())
	case status >= http.StatusBadRequest && status < http.StatusInternalServerError:
		// 401 included: the proxy's credentials are refused, never agy's login.
		message := antigravityRelayRefusal(err)
		if marker := coreauth.RecoveryMarker(err); marker != "" && !strings.Contains(message, marker) {
			message += marker
		}
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", message)
	case status >= http.StatusInternalServerError:
		message := "Cloud Code is unavailable."
		if marker := coreauth.RecoveryMarker(err); marker != "" {
			message += marker
		}
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", message)
	default:
		log.Warnf("antigravity relay: call failed: %v", err)
		writeAntigravityRelayError(c, http.StatusBadGateway, "UNAVAILABLE", "The proxy could not complete the Cloud Code call.")
	}
}

func antigravityRelayRefusal(err error) string {
	var authErr *coreauth.Error
	if errors.As(err, &authErr) && authErr != nil && (authErr.Code == "auth_not_found" || authErr.Code == "auth_unavailable") {
		return "The proxy has no usable Antigravity credential."
	}
	if message := strings.TrimSpace(err.Error()); message != "" {
		return message
	}
	return "The proxy refuses this call."
}

// writeAntigravityRelayExhausted answers a call that found every credential
// cooling down (or paused for a switchover cooldown), in Google's QUOTA_EXHAUSTED
// shape, so agy stops cleanly and clients such as T3 Code schedule auto-resume
// for the exact switchover/recovery timestamp.
func writeAntigravityRelayExhausted(c *gin.Context, err error, model string, overrideRetryAt time.Time) {
	now := time.Now()
	retryAfter := time.Duration(0)
	var retryAt time.Time
	if !overrideRetryAt.IsZero() && overrideRetryAt.After(now) {
		retryAt = antigravityrelay.CeilTimeToSecond(overrideRetryAt)
		retryAfter = retryAt.Sub(now)
	}
	if retryAt.IsZero() {
		var exact interface{ RetryAt() time.Time }
		if errors.As(err, &exact) {
			if at := exact.RetryAt(); !at.IsZero() {
				retryAt = antigravityrelay.CeilTimeToSecond(at)
			}
		}
	}
	if retryAfter == 0 {
		var hinted interface{ RetryAfter() *time.Duration }
		if errors.As(err, &hinted) {
			if d := hinted.RetryAfter(); d != nil && *d > 0 {
				retryAfter = *d
			}
		}
	}
	// A local cooldown carries its wait as a Retry-After header instead.
	var cooldown interface{ SafeResponseHeaders() http.Header }
	if retryAfter == 0 && errors.As(err, &cooldown) {
		if seconds, errParse := strconv.Atoi(cooldown.SafeResponseHeaders().Get("Retry-After")); errParse == nil && seconds > 0 {
			retryAfter = time.Duration(seconds) * time.Second
		}
	}
	if retryAfter == 0 && retryAt.After(now) {
		retryAfter = retryAt.Sub(now)
	}
	if retryAt.IsZero() && retryAfter > 0 {
		retryAt = antigravityrelay.CeilTimeToSecond(now.Add(retryAfter))
	}

	message := "Every Antigravity credential of the proxy has exhausted its quota for this call."
	var switchover interface{ SwitchoverSwitching() bool }
	if errors.As(err, &switchover) && switchover.SwitchoverSwitching() {
		message = "Antigravity account quota exhausted; switching to another account after cooldown."
	}
	seconds := int64(0)
	if retryAfter > 0 {
		seconds = int64((retryAfter + time.Second - 1) / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		message += " Resets in " + (time.Duration(seconds) * time.Second).String() + "."
	}
	if marker := coreauth.RecoveryMarker(err); marker != "" {
		message += marker
	}

	errorInfoMeta := map[string]any{}
	if trimmedModel := strings.TrimSpace(model); trimmedModel != "" {
		errorInfoMeta["model"] = trimmedModel
	}
	if seconds > 0 {
		errorInfoMeta["quotaResetDelay"] = fmt.Sprintf("%ds", seconds)
		if !retryAt.IsZero() {
			errorInfoMeta["quotaResetTimeStamp"] = retryAt.UTC().Format(time.RFC3339)
		}
	}
	errorInfo := map[string]any{
		"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
		"reason": "QUOTA_EXHAUSTED",
		"domain": "cloudcode-pa.googleapis.com",
	}
	if len(errorInfoMeta) > 0 {
		errorInfo["metadata"] = errorInfoMeta
	}
	details := []any{errorInfo}
	if seconds > 0 {
		details = append(details, map[string]any{
			"@type":      "type.googleapis.com/google.rpc.RetryInfo",
			"retryDelay": fmt.Sprintf("%ds", seconds),
		})
		c.Header("Retry-After", fmt.Sprintf("%d", seconds))
	}

	errObj := map[string]any{
		"code":    http.StatusTooManyRequests,
		"message": message,
		"status":  "RESOURCE_EXHAUSTED",
		"details": details,
	}
	writeAntigravityRelayJSON(c, http.StatusTooManyRequests, map[string]any{"error": errObj})
}

func writeAntigravityRelayError(c *gin.Context, status int, code, message string) {
	writeAntigravityRelayBody(c, status, antigravityrelay.ErrorBody(status, code, message))
}

func writeAntigravityRelayJSON(c *gin.Context, status int, value any) {
	body, errMarshal := json.Marshal(value)
	if errMarshal != nil {
		writeAntigravityRelayError(c, status, "INTERNAL", "The proxy could not render its answer.")
		return
	}
	writeAntigravityRelayBody(c, status, body)
}

func writeAntigravityRelayBody(c *gin.Context, status int, body []byte) {
	c.Abort()
	c.Data(status, "application/json; charset=UTF-8", body)
}
