package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// The Antigravity relay's calls reach this executor as passthrough requests
// (Options.Passthrough), one attempt per credential the auth manager selects.
// The executor sends the official Antigravity CLI's request to Cloud Code
// (v1internal), aicode (v1alpha) or Google's userinfo endpoint byte for byte,
// with agy's own headers and only Authorization swapped for the credential's
// access token. Two exceptions change the request:
//
//   - the top-level "project" of a v1internal body is replaced when the
//     selected credential's own project is known and differs, because agy
//     holds the project of the account that answered its loadCodeAssist;
//   - nothing else: payload rules (payload config) do not apply to relayed
//     calls, since the relay's contract is that agy's request reaches Google
//     as agy sent it.
//
// Upstream error answers come back as errors that the conductor classifies
// like any other attempt (cooldowns, failover, refresh after 401, risk
// guards); they carry the answer as sent, so the relay can pass it on
// unchanged when no other credential takes the call. A successful answer is
// passed through as it arrives, and a copy is parsed for quota, project and
// token usage. An error frame inside an HTTP 200 generate answer goes through
// the risk guards; when it suspends the account (TOS_VIOLATION,
// VALIDATION_REQUIRED) the call also fails after its bytes were passed on, so
// the auth manager handles it like the same error sent as an HTTP 403.

// antigravityPassthroughErrorBodyLimit bounds how much of an error answer is
// read; Google's error answers are far smaller.
const antigravityPassthroughErrorBodyLimit = 4 << 20

// antigravityPassthroughError is an upstream error answer of a relayed call:
// the classified statusErr the conductor acts on, and the answer as the
// upstream sent it. status is the answer's HTTP status, which differs from
// the classified one for an error frame inside an HTTP 200 answer.
type antigravityPassthroughError struct {
	statusErr
	status int
	header http.Header
	body   []byte
}

func (e antigravityPassthroughError) Unwrap() error { return e.statusErr }

// UpstreamResponse returns the upstream answer as it was sent.
func (e antigravityPassthroughError) UpstreamResponse() (int, http.Header, []byte) {
	status := e.status
	if status == 0 {
		status = e.statusErr.code
	}
	return status, e.header.Clone(), bytes.Clone(e.body)
}

// antigravityPassthroughCall is one prepared relayed call.
type antigravityPassthroughCall struct {
	pt       *cliproxyexecutor.PassthroughRequest
	auth     *cliproxyauth.Auth
	model    string
	generate bool
	stream   bool
	reporter *helps.UsageReporter
	release  func()
}

func (e *AntigravityExecutor) executePassthrough(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (resp cliproxyexecutor.Response, err error) {
	call := e.newPassthroughCall(ctx, auth, req, opts, false)
	if call.reporter != nil {
		defer call.reporter.TrackFailure(ctx, &err)
	}
	defer call.release()
	httpResp, errSend := e.sendPassthrough(ctx, call)
	if errSend != nil {
		return resp, errSend
	}
	defer func() {
		if errClose := httpResp.Body.Close(); errClose != nil {
			log.Debugf("antigravity relay: close response body: %v", errClose)
		}
	}()
	body, errRead := io.ReadAll(httpResp.Body)
	if errRead != nil {
		return resp, errRead
	}
	if decoded, ok := helps.DecodeRelayBody(body, httpResp.Header.Get("Content-Encoding")); ok {
		observeCtx := context.WithoutCancel(ctx)
		failure := e.passthroughInBandError(observeCtx, call, decoded)
		e.observePassthroughAnswer(observeCtx, call, decoded, failure)
		if terminal, ok := passthroughTerminalFailure(failure); ok {
			return resp, antigravityPassthroughError{statusErr: terminal, status: httpResp.StatusCode, header: httpResp.Header.Clone(), body: body}
		}
	}
	if call.pt.Response != nil {
		call.pt.Response(httpResp.StatusCode, httpResp.Header.Clone())
	}
	return cliproxyexecutor.Response{Payload: body, Headers: httpResp.Header.Clone()}, nil
}

func (e *AntigravityExecutor) executePassthroughStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (_ *cliproxyexecutor.StreamResult, err error) {
	call := e.newPassthroughCall(ctx, auth, req, opts, true)
	if call.reporter != nil {
		defer call.reporter.TrackFailure(ctx, &err)
	}
	releaseOwned := false
	defer func() {
		if !releaseOwned {
			call.release()
		}
	}()
	httpResp, errSend := e.sendPassthrough(ctx, call)
	if errSend != nil {
		return nil, errSend
	}
	encoding := httpResp.Header.Get("Content-Encoding")
	publishCtx := context.WithoutCancel(ctx)
	// failure is set on the reading goroutine when the stream ends, before
	// the Read that reports EOF returns.
	var failure *statusErr
	body := helps.ObserveRelayBody(httpResp.Body, func(copied []byte, complete bool) {
		if !complete {
			return
		}
		decoded, ok := helps.DecodeRelayBody(copied, encoding)
		if !ok {
			return
		}
		failure = e.passthroughInBandError(publishCtx, call, decoded)
		go e.observePassthroughAnswer(publishCtx, call, decoded, failure)
	})
	out := make(chan cliproxyexecutor.StreamChunk)
	releaseOwned = true
	go func() {
		defer close(out)
		defer call.release()
		defer func() {
			if errClose := body.Close(); errClose != nil {
				log.Debugf("antigravity relay: close stream body: %v", errClose)
			}
		}()
		buf := make([]byte, 32<<10)
		for {
			n, errRead := body.Read(buf)
			if n > 0 {
				select {
				case out <- cliproxyexecutor.StreamChunk{Payload: bytes.Clone(buf[:n])}:
				case <-ctx.Done():
					return
				}
			}
			if errRead != nil {
				if errors.Is(errRead, io.EOF) {
					// The bytes already reached agy; the failure only tells the
					// auth manager that the account is suspended.
					if terminal, ok := passthroughTerminalFailure(failure); ok {
						select {
						case out <- cliproxyexecutor.StreamChunk{Err: terminal}:
						case <-ctx.Done():
						}
					}
					return
				}
				if ctx.Err() == nil {
					select {
					case out <- cliproxyexecutor.StreamChunk{Err: errRead}:
					case <-ctx.Done():
					}
				}
				return
			}
		}
	}()
	if call.pt.Response != nil {
		call.pt.Response(httpResp.StatusCode, httpResp.Header.Clone())
	}
	return &cliproxyexecutor.StreamResult{Headers: httpResp.Header.Clone(), Chunks: out}, nil
}

func (e *AntigravityExecutor) newPassthroughCall(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, stream bool) *antigravityPassthroughCall {
	pt := opts.Passthrough
	call := &antigravityPassthroughCall{
		pt:       pt,
		auth:     auth,
		model:    strings.TrimSpace(req.Model),
		generate: pt.API != antigravityrelay.APIUserinfo && antigravityrelay.GenerateMethod(pt.Call),
		stream:   stream,
		release:  func() {},
	}
	if call.generate {
		call.reporter = helps.NewExecutorUsageReporter(ctx, e, call.model, auth)
		call.reporter.SetStream(stream)
	}
	return call
}

// sendPassthrough sends the call on the selected credential and returns the
// upstream answer when it is a success. An error answer comes back as an
// antigravityPassthroughError, after the same bookkeeping an executed request
// gets (429 state, 403 transport eviction, risk guards).
func (e *AntigravityExecutor) sendPassthrough(ctx context.Context, call *antigravityPassthroughCall) (*http.Response, error) {
	pt := call.pt
	if antigravityInTOSPause(e.cfg, call.auth) {
		return nil, newAntigravityTOSPauseStatusErr()
	}
	token, errToken := e.passthroughAccessToken(ctx, call)
	if errToken != nil {
		return nil, errToken
	}
	target, errTarget := e.passthroughURL(pt)
	if errTarget != nil {
		return nil, errTarget
	}
	body := pt.Body
	if pt.API == antigravityrelay.APICloudCode {
		body = e.passthroughBodyForCredential(call.auth, body)
	}
	if call.generate {
		release, errRisk := e.admitAntigravityRiskAttempt(ctx, call.auth, body, pt.Header, call.reporter)
		if errRisk != nil {
			return nil, errRisk
		}
		call.release = release
	}

	client := newAntigravityHTTPClient(ctx, e.cfg, call.auth, 0)
	if call.reporter != nil {
		client = call.reporter.TrackHTTPClient(client)
	}
	traced := *helps.WithAntigravityHTTPClientTrace(client, call.auth, "relay")
	// Redirects reach the client as they are, like every other answer.
	traced.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	for attempt := 0; ; attempt++ {
		httpReq, errReq := newPassthroughHTTPRequest(ctx, pt, target, token, body)
		if errReq != nil {
			return nil, errReq
		}
		httpResp, errDo := traced.Do(httpReq)
		if errDo != nil {
			return nil, errDo
		}
		if httpResp.StatusCode < http.StatusBadRequest {
			return httpResp, nil
		}
		raw, errRead := io.ReadAll(io.LimitReader(httpResp.Body, antigravityPassthroughErrorBodyLimit))
		if errClose := httpResp.Body.Close(); errClose != nil {
			log.Debugf("antigravity relay: close error body: %v", errClose)
		}
		if errRead != nil {
			return nil, errRead
		}
		decoded, okDecode := helps.DecodeRelayBody(raw, httpResp.Header.Get("Content-Encoding"))
		if !okDecode {
			decoded = nil
		}
		if retryable, retryAfter := e.shouldAntigravitySameAuthMicroRetry(ctx, call.auth, httpResp.StatusCode, httpResp.Header, decoded); retryable && attempt < helps.AntigravityMaxTPURetriesFor(ctx) {
			backoff := helps.AntigravityTPURetryBackoff(attempt, retryAfter)
			log.Debugf("antigravity relay: same-auth micro-retry %d/%d on status %d (backoff=%s)", attempt+1, helps.AntigravityMaxTPURetries, httpResp.StatusCode, backoff)
			if errSleep := antigravityTPURetrySleep(ctx, backoff); errSleep != nil {
				return nil, errSleep
			}
			continue
		}
		classified := e.applyAntigravityUpstreamError(ctx, call.auth, call.model, false, antigravityReasoningReplayScope{}, httpResp.StatusCode, httpResp.Header, decoded)
		var se statusErr
		if !errors.As(classified, &se) {
			return nil, classified
		}
		if httpResp.StatusCode == http.StatusUnauthorized {
			log.WithField("auth_id", call.auth.ID).Debug("antigravity relay: upstream rejected the access token")
		}
		if se.validationRequired {
			// A relayed session stays on its credential, so a validation
			// challenge ends the call as a TOS_VIOLATION does instead of moving
			// it to another account; the auth manager refuses the session's
			// later calls locally.
			se.requestStop = true
		}
		return nil, antigravityPassthroughError{statusErr: se, status: httpResp.StatusCode, header: httpResp.Header.Clone(), body: raw}
	}
}

// passthroughAccessToken returns the token the call carries: the credential's
// access token, refreshed through the executor's token code when it is about
// to expire, or for aicode the downscoped aicode token upstream's own aicode
// requests use (the access token when the credential cannot mint one).
func (e *AntigravityExecutor) passthroughAccessToken(ctx context.Context, call *antigravityPassthroughCall) (string, error) {
	token, updated, _, errToken := e.ensureAccessTokenWithOptions(ctx, call.auth, false)
	if errToken != nil {
		return "", errToken
	}
	if updated != nil {
		call.auth = updated
	}
	if call.pt.API != antigravityrelay.APIAICode {
		return token, nil
	}
	aicodeToken, errAICode := e.ensureAICodeAccessToken(ctx, call.auth)
	if errAICode != nil {
		if errors.Is(errAICode, errAICodeScopeMissing) {
			return token, nil
		}
		return "", errAICode
	}
	return aicodeToken, nil
}

func (e *AntigravityExecutor) passthroughURL(pt *cliproxyexecutor.PassthroughRequest) (string, error) {
	relayCfg := e.relayConfig()
	var target string
	switch pt.API {
	case antigravityrelay.APICloudCode:
		target = relayCfg.EffectiveUpstreamURL() + "/" + antigravityrelay.APICloudCode + ":" + pt.Call
	case antigravityrelay.APIAICode:
		target = relayCfg.EffectiveAICodeURL() + "/" + antigravityrelay.APIAICode + ":" + pt.Call
	case antigravityrelay.APIUserinfo:
		target = relayCfg.EffectiveUserinfoURL()
	default:
		return "", statusErr{code: http.StatusNotFound, msg: fmt.Sprintf("antigravity relay: unknown upstream API %q", pt.API), requestScoped: true}
	}
	if pt.RawQuery != "" {
		separator := "?"
		if strings.Contains(target, "?") {
			separator = "&"
		}
		target += separator + pt.RawQuery
	}
	return target, nil
}

func newPassthroughHTTPRequest(ctx context.Context, pt *cliproxyexecutor.PassthroughRequest, target, token string, body []byte) (*http.Request, error) {
	method := pt.Method
	if method == "" {
		method = http.MethodPost
	}
	httpReq, errReq := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if errReq != nil {
		return nil, errReq
	}
	if len(body) == 0 {
		httpReq.Body = http.NoBody
		httpReq.GetBody = nil
		httpReq.ContentLength = 0
	}
	antigravityrelay.CopyRequestHeaders(httpReq.Header, pt.Header)
	httpReq.Header.Set("Authorization", "Bearer "+token)
	return httpReq, nil
}

// passthroughBodyForCredential replaces the top-level "project" of a Cloud
// Code body with the selected credential's own project, when that project is
// known and differs from the one agy sent. Everything else stays byte for
// byte as agy sent it.
func (e *AntigravityExecutor) passthroughBodyForCredential(auth *cliproxyauth.Auth, body []byte) []byte {
	if len(body) == 0 || auth == nil {
		return body
	}
	project := antigravityrelay.Project(auth.ID)
	if project == "" {
		project = antigravityProjectIDFromAuth(auth)
	}
	if project == "" {
		return body
	}
	sent := ojson.GetBytesNoCopy(body, "project")
	if sent.Type != ojson.String || sent.Str == project {
		return body
	}
	doc := ojson.NewDoc(body)
	if errSet := doc.Set("project", project); errSet != nil {
		log.Debugf("antigravity relay: keep the client's project: %v", errSet)
		return body
	}
	log.WithField("auth_id", auth.ID).Debug("antigravity relay: replaced the client's project with the credential's own")
	return doc.Bytes()
}

// passthroughInBandError returns the error frame an HTTP 200 generate answer
// carries (the JSON body's "error", or the first server-sent event with one),
// classified and passed through the risk guards, or nil.
func (e *AntigravityExecutor) passthroughInBandError(ctx context.Context, call *antigravityPassthroughCall, body []byte) *statusErr {
	if !call.generate {
		return nil
	}
	frame := helps.RelayErrorFrame(body, call.stream)
	if frame == nil {
		return nil
	}
	status := antigravityInBandErrorStatusCode(ojson.GetBytesNoCopy(frame, "error"))
	failure := e.applyAntigravityRiskGuards(ctx, call.auth, newAntigravityStatusErr(status, frame))
	return &failure
}

// passthroughTerminalFailure turns an in-band error frame that suspends the
// account (TOS_VIOLATION, VALIDATION_REQUIRED) into the call's failure, so the
// auth manager disables the credential and keeps the session on it exactly
// as for an HTTP 403. Other in-band errors are only observed: the answer
// already reached agy as a success.
func passthroughTerminalFailure(failure *statusErr) (statusErr, bool) {
	if failure == nil || (!failure.tosViolation && !failure.validationRequired) {
		return statusErr{}, false
	}
	terminal := *failure
	terminal.requestStop = true
	return terminal, true
}

// observePassthroughAnswer reads the decoded copy of a successful answer once
// it has been passed on: quota and project from fetchAvailableModels,
// retrieveUserQuotaSummary and loadCodeAssist, and the token usage of
// generate calls, recorded as a failure when the answer carried an in-band
// error frame.
func (e *AntigravityExecutor) observePassthroughAnswer(ctx context.Context, call *antigravityPassthroughCall, body []byte, failure *statusErr) {
	if call.pt.API == antigravityrelay.APICloudCode && call.auth != nil {
		antigravityrelay.CaptureResponse(call.auth.ID, call.pt.Call, body)
	}
	if !call.generate || call.reporter == nil {
		return
	}
	if failure != nil {
		detail, _ := helps.RelayUsage(body, call.stream)
		call.reporter.PublishFailureWithDetail(ctx, detail, *failure)
		return
	}
	if detail, found := helps.RelayUsage(body, call.stream); found {
		call.reporter.Publish(ctx, detail)
		return
	}
	call.reporter.EnsurePublished(ctx)
}

func (e *AntigravityExecutor) relayConfig() config.AntigravityRelayConfig {
	if e == nil || e.cfg == nil {
		return config.AntigravityRelayConfig{}
	}
	return e.cfg.Antigravity.Relay
}
