package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// antigravityRelayErrorBodyLimit bounds how much of an outage answer is kept
// for the log line; the answer itself never reaches the client.
const antigravityRelayErrorBodyLimit = 64 << 10

// Relay sends one Cloud Code call of the official Antigravity CLI unchanged,
// with only Authorization swapped for the credential's real access token. The
// token is refreshed only when it is expired or about to expire, or when the
// upstream answers 401; after that refresh the call is sent once more. The
// client must never see a 401, since it would then refresh against Google with
// its placeholder credential, so a credential the upstream keeps rejecting is
// reported as 403.
//
// Upstream 5xx answers (except 501) and connection failures come back as
// errors, so the caller can hold the call through the outage. Every other
// answer comes back as the response, its body passed through as read; a copy
// is parsed for quota and token usage after it ends.
func (e *AntigravityExecutor) Relay(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyauth.RelayRequest) (*http.Response, error) {
	if auth == nil {
		return nil, statusErr{code: http.StatusForbidden, msg: "The proxy has no Antigravity credential for this client."}
	}
	token, refreshed, _, errToken := e.ensureAccessTokenWithOptions(ctx, auth, false)
	if errToken != nil {
		return nil, antigravityRelayCredentialError(errToken)
	}
	if refreshed != nil {
		auth = refreshed
	}
	var reporter *helps.UsageReporter
	if req.RPC == "generateContent" || req.RPC == "streamGenerateContent" {
		reporter = helps.NewUsageReporter(ctx, antigravityAuthType, req.Model, auth)
	}
	resp, errSend := e.sendRelay(ctx, auth, token, req)
	if errSend != nil {
		return nil, errSend
	}
	if resp.StatusCode == http.StatusUnauthorized {
		drainAntigravityRelayBody(resp)
		renewed, errRefresh := e.forceRelayRefresh(ctx, auth, token)
		if errRefresh != nil {
			return nil, antigravityRelayCredentialError(errRefresh)
		}
		auth = renewed
		token = metaStringValue(auth.Metadata, "access_token")
		if resp, errSend = e.sendRelay(ctx, auth, token, req); errSend != nil {
			return nil, errSend
		}
		if resp.StatusCode == http.StatusUnauthorized {
			drainAntigravityRelayBody(resp)
			log.WithField("auth_id", auth.ID).Warn("antigravity relay: Cloud Code rejects the credential after a refresh")
			return nil, statusErr{code: http.StatusForbidden, msg: "Cloud Code rejects the proxy's Antigravity credential even after a refresh. Sign in again in the proxy."}
		}
	}
	if antigravityRelayOutageStatus(resp.StatusCode) {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, antigravityRelayErrorBodyLimit))
		drainAntigravityRelayBody(resp)
		return nil, statusErr{code: resp.StatusCode, msg: fmt.Sprintf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))}
	}
	e.observeRelayResponse(ctx, auth, req, resp, reporter)
	return resp, nil
}

func (e *AntigravityExecutor) sendRelay(ctx context.Context, auth *cliproxyauth.Auth, token string, req cliproxyauth.RelayRequest) (*http.Response, error) {
	if strings.TrimSpace(token) == "" {
		return nil, statusErr{code: http.StatusForbidden, msg: "The proxy's Antigravity credential has no access token. Sign in again in the proxy."}
	}
	method := req.Method
	if method == "" {
		method = http.MethodPost
	}
	httpReq, errReq := http.NewRequestWithContext(ctx, method, req.URL, bytes.NewReader(req.Body))
	if errReq != nil {
		return nil, errReq
	}
	if len(req.Body) == 0 {
		httpReq.Body = http.NoBody
		httpReq.GetBody = nil
	}
	antigravityrelay.CopyRequestHeaders(httpReq.Header, req.Header)
	httpReq.Header.Set("Authorization", "Bearer "+token)
	client := *helps.WithAntigravityHTTPClientTrace(newAntigravityHTTPClient(ctx, e.cfg, auth, 0), auth, "relay")
	// Redirects reach the client as they are, like every other answer.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(httpReq)
}

// forceRelayRefresh refreshes the credential after the upstream rejected
// rejectedToken, unless another request already replaced that token.
func (e *AntigravityExecutor) forceRelayRefresh(ctx context.Context, auth *cliproxyauth.Auth, rejectedToken string) (*cliproxyauth.Auth, error) {
	updated, errRefresh := cliproxyauth.RefreshExecutionAuth(ctx, auth, func(callCtx context.Context, latest *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
		if current := metaStringValue(latest.Metadata, "access_token"); current != "" && current != rejectedToken && !antigravityNeedsAccessTokenRefresh(latest) {
			return nil, nil
		}
		return e.refreshTokenWithOptions(detachedAntigravityCredentialContext(callCtx), latest.Clone(), callCtx, false)
	})
	if errRefresh != nil {
		return nil, errRefresh
	}
	if updated == nil {
		updated = auth
	}
	if metaStringValue(updated.Metadata, "access_token") == "" {
		return nil, statusErr{code: http.StatusForbidden, msg: "The proxy's Antigravity credential has no access token. Sign in again in the proxy."}
	}
	return updated, nil
}

// antigravityRelayCredentialError turns a refusal to refresh the credential
// into a 403 for the client. Connection failures and upstream 5xx stay as
// they are, so the caller holds the call until the token endpoint answers.
func antigravityRelayCredentialError(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return err
	}
	code := antigravityStatusCodeFromError(err)
	if code == 0 || code >= http.StatusInternalServerError {
		return err
	}
	log.WithError(err).Warn("antigravity relay: credential refresh refused")
	return statusErr{code: http.StatusForbidden, msg: fmt.Sprintf("The proxy could not refresh its Antigravity credential (status %d). Sign in again in the proxy.", code), cause: err}
}

// antigravityRelayOutageStatus reports whether an upstream answer means the
// upstream is down or overloaded, so the call is held instead of answered.
func antigravityRelayOutageStatus(status int) bool {
	return status >= http.StatusInternalServerError && status != http.StatusNotImplemented && status != http.StatusHTTPVersionNotSupported
}

func drainAntigravityRelayBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, antigravityRelayErrorBodyLimit))
	if errClose := resp.Body.Close(); errClose != nil {
		log.Debugf("antigravity relay: close response body: %v", errClose)
	}
}

// observeRelayResponse parses a copy of a successful answer once it has been
// passed on: quota from fetchAvailableModels, retrieveUserQuotaSummary and
// loadCodeAssist, token usage from generateContent and streamGenerateContent.
func (e *AntigravityExecutor) observeRelayResponse(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyauth.RelayRequest, resp *http.Response, reporter *helps.UsageReporter) {
	if resp.StatusCode != http.StatusOK || resp.Body == nil {
		return
	}
	quota := antigravityrelay.QuotaMethod(req.RPC)
	stream := req.RPC == "streamGenerateContent"
	generate := stream || req.RPC == "generateContent"
	if !quota && !generate {
		return
	}
	authID := auth.ID
	encoding := resp.Header.Get("Content-Encoding")
	publishCtx := context.WithoutCancel(ctx)
	resp.Body = helps.ObserveRelayBody(resp.Body, func(copied []byte, complete bool) {
		body, ok := helps.DecodeRelayBody(copied, encoding)
		if !ok {
			return
		}
		if quota && complete {
			antigravityrelay.CaptureQuota(authID, req.RPC, body)
		}
		if generate && reporter != nil {
			reporter.SetStream(stream)
			if detail, found := helps.RelayUsage(body, stream); found {
				reporter.Publish(publishCtx, detail)
			}
		}
	})
}
