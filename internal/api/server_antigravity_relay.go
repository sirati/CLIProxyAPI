package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/middleware"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// The Antigravity relay lets the official Antigravity CLI (agy) run in
// Google-account mode against this proxy (agy acp --cloud_code_endpoint
// <proxy>). agy authenticates with a relay token (relay.client-tokens) or,
// when none is configured, one of the proxy's client API keys as its Bearer
// token; the relay forwards each Cloud Code call byte for byte with only
// Authorization swapped for the real access token of the bound Antigravity
// credential.
//
// agy must never see a 401: it would refresh against Google with its
// placeholder refresh token and lose its session. Every refusal here is
// therefore a 403 (or a 5xx), never a 401.

const antigravityRelayRPCPrefix = "/v1internal:"

func (s *Server) registerAntigravityRelayRoutes() {
	s.engine.POST("/v1internal:method", s.handleAntigravityRelay)
	s.engine.GET("/oauth2/v2/userinfo", s.handleAntigravityRelay)
}

func (s *Server) handleAntigravityRelay(c *gin.Context) {
	cfg := s.getConfig()
	if cfg == nil || !cfg.Antigravity.Relay.Enabled {
		closeUnconsumedRequestOnAbort(c)
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	relayCfg := cfg.Antigravity.Relay
	rpc := ""
	if c.Request.Method == http.MethodPost {
		rpc = strings.TrimPrefix(c.Request.URL.Path, antigravityRelayRPCPrefix)
		if rpc == c.Request.URL.Path || !validAntigravityRelayMethod(rpc) {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
	}

	principal, ok := s.authenticateAntigravityRelay(c, relayCfg)
	if !ok {
		return
	}
	versions := relayCfg.EffectiveSupportedClientVersions()
	// agy makes its userinfo call with Go's default user agent, so only Cloud
	// Code calls are checked for the official client; the client key already
	// authenticated userinfo.
	if userAgent := c.GetHeader("User-Agent"); rpc != "" && !antigravityrelay.ClientAllowed(userAgent, versions) {
		log.Infof("antigravity relay: rejected client with user agent %q", userAgent)
		writeAntigravityRelayBody(c, http.StatusForbidden, antigravityrelay.RejectBody(versions))
		return
	}

	target := relayCfg.EffectiveUserinfoURL()
	if rpc != "" {
		target = relayCfg.EffectiveUpstreamURL() + antigravityRelayRPCPrefix + rpc
	}
	if rawQuery := antigravityrelay.ForwardQuery(c.Request.URL.RawQuery); rawQuery != "" {
		separator := "?"
		if strings.Contains(target, "?") {
			separator = "&"
		}
		target += separator + rawQuery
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
	model := ""
	if rpc != "" && len(body) > 0 {
		model = strings.TrimSpace(ojson.GetBytes(body, "model").String())
	}

	manager := s.relayAuthManager()
	if manager == nil {
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy has no credential manager.")
		return
	}
	auth, errBind := antigravityRelayCredential(manager, principal, relayCfg)
	if errBind != nil {
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", errBind.Error())
		return
	}

	ctx := c.Request.Context()
	resp, errRelay := manager.Relay(ctx, auth, coreauth.RelayRequest{
		Method: c.Request.Method,
		URL:    target,
		Header: c.Request.Header,
		Body:   body,
		RPC:    rpc,
		Model:  model,
	})
	if errRelay != nil {
		if ctx.Err() != nil {
			// The client left while the call was held; nobody reads an answer.
			return
		}
		writeAntigravityRelayFailure(c, errRelay)
		return
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("antigravity relay: close upstream body: %v", errClose)
		}
	}()
	if resp.StatusCode == http.StatusUnauthorized {
		// The executor answers an upstream 401 itself; never pass one on.
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", "Cloud Code rejects the proxy's Antigravity credential.")
		return
	}
	antigravityrelay.CopyResponseHeaders(c.Writer.Header(), resp.Header)
	c.Writer.WriteHeader(resp.StatusCode)
	c.Writer.WriteHeaderNow()
	flusher, _ := c.Writer.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	buf := make([]byte, 32<<10)
	for {
		n, errBody := resp.Body.Read(buf)
		if n > 0 {
			if _, errWrite := c.Writer.Write(buf[:n]); errWrite != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if errBody != nil {
			if !errors.Is(errBody, io.EOF) && ctx.Err() == nil {
				log.Warnf("antigravity relay: upstream body of %s ended early: %v", relayCallName(rpc), errBody)
			}
			return
		}
	}
}

func (s *Server) relayAuthManager() *coreauth.Manager {
	if s == nil || s.handlers == nil {
		return nil
	}
	return s.handlers.AuthManager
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
// Google's userinfo endpoint). The principal is a hash of the token: it keeps
// per-token credential bindings apart without putting the token itself into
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

// validAntigravityRelayMethod accepts v1internal method names such as
// streamGenerateContent.
func validAntigravityRelayMethod(method string) bool {
	if method == "" || len(method) > 64 {
		return false
	}
	for _, r := range method {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

func relayCallName(rpc string) string {
	if rpc == "" {
		return "userinfo"
	}
	return rpc
}

var errNoAntigravityRelayCredential = errors.New("The proxy has no active Antigravity credential for this client.")

// antigravityRelayCredential picks the credential a relay client uses. One
// Antigravity CLI instance must stay on one account, because loadCodeAssist
// returns a per-account project that it sends back later. A configured
// credential wins; otherwise each client key is bound to one active credential
// and kept on it.
//
// A credential that a terminal account error (TOS_VIOLATION or
// VALIDATION_REQUIRED) disabled keeps its clients: it is returned as it is,
// and the manager refuses the call with a 403 that names the reason, so a
// client never moves the traffic that got one account suspended onto another.
func antigravityRelayCredential(manager *coreauth.Manager, clientKey string, relayCfg config.AntigravityRelayConfig) (*coreauth.Auth, error) {
	var candidates, suspended []*coreauth.Auth
	for _, auth := range manager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		switch {
		case coreauth.HasTerminalAccountSuspension(auth):
			suspended = append(suspended, auth)
		case !auth.Disabled && auth.Status != coreauth.StatusDisabled:
			candidates = append(candidates, auth)
		}
	}
	if want := strings.TrimSpace(relayCfg.Credential); want != "" {
		for _, auth := range slices.Concat(candidates, suspended) {
			if antigravityRelayCredentialMatches(auth, want) {
				return auth, nil
			}
		}
		log.Warnf("antigravity relay: configured credential %q is not an active Antigravity credential", want)
		return nil, errNoAntigravityRelayCredential
	}
	if bound := antigravityrelay.Bound(clientKey); bound != "" {
		if index := slices.IndexFunc(suspended, func(auth *coreauth.Auth) bool { return auth.ID == bound }); index >= 0 {
			return suspended[index], nil
		}
	}
	if len(candidates) == 0 {
		if len(suspended) == 1 {
			return suspended[0], nil
		}
		return nil, errNoAntigravityRelayCredential
	}
	ids := make([]string, 0, len(candidates))
	for _, auth := range candidates {
		ids = append(ids, auth.ID)
	}
	bound := antigravityrelay.Bind(clientKey, ids)
	index := slices.IndexFunc(candidates, func(auth *coreauth.Auth) bool { return auth.ID == bound })
	if index < 0 {
		return nil, errNoAntigravityRelayCredential
	}
	return candidates[index], nil
}

func antigravityRelayCredentialMatches(auth *coreauth.Auth, want string) bool {
	if auth.ID == want || auth.FileName == want || auth.EnsureIndex() == want {
		return true
	}
	if email, _ := auth.Metadata["email"].(string); email != "" && strings.EqualFold(strings.TrimSpace(email), want) {
		return true
	}
	return false
}

// writeAntigravityRelayFailure answers a call the relay could not complete.
// Errors with a 4xx status are refusals about the credential, reported as 403
// so the client never refreshes its placeholder token.
func writeAntigravityRelayFailure(c *gin.Context, err error) {
	if errors.Is(err, handoff.ErrFrozen) {
		// The handoff re-runs the call in the new process and drops this answer.
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "The proxy is restarting.")
		return
	}
	status := 0
	var coder interface{ StatusCode() int }
	if errors.As(err, &coder) {
		status = coder.StatusCode()
	}
	switch {
	case status >= http.StatusBadRequest && status < http.StatusInternalServerError:
		writeAntigravityRelayError(c, http.StatusForbidden, "PERMISSION_DENIED", err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeAntigravityRelayError(c, http.StatusServiceUnavailable, "UNAVAILABLE", "Cloud Code did not answer in time.")
	default:
		log.Warnf("antigravity relay: call failed: %v", err)
		writeAntigravityRelayError(c, http.StatusBadGateway, "UNAVAILABLE", "The proxy could not complete the Cloud Code call.")
	}
}

func writeAntigravityRelayError(c *gin.Context, status int, code, message string) {
	writeAntigravityRelayBody(c, status, antigravityrelay.ErrorBody(status, code, message))
}

func writeAntigravityRelayBody(c *gin.Context, status int, body []byte) {
	c.Abort()
	c.Data(status, "application/json; charset=UTF-8", body)
}
