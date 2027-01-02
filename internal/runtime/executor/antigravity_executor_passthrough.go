package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// The Antigravity relay's calls reach this executor as passthrough requests
// (Options.Passthrough), one attempt per credential the auth manager selects.
// The executor sends the official Antigravity CLI's request to Cloud Code
// (v1internal), aicode (v1alpha) or Google's userinfo endpoint byte for byte on
// normal same-account turns, with agy's own headers and only Authorization
// swapped for the credential's access token. Exceptions isolate accounts when
// routing or failover requires it:
//
//   - foreign personal Cloud Code project IDs and X-Goog-User-Project headers
//     are replaced with the selected credential's own project (or removed if
//     unknown);
//   - foreign conversation/cascade/trajectory/execution/request/session IDs are
//     deterministically remapped to credential-scoped UUIDv4 / FNV-1a values so
//     failover never links two accounts;
//   - foreign or unverified thoughtSignatures are scrubbed (Claude- and
//     Gemini-aware) and validated before sending;
//   - payload rules (payload config) do not apply to relayed calls.
//
// Upstream error answers come back as errors that the conductor classifies
// like any other attempt (cooldowns, failover, refresh after 401, risk
// guards); they carry the answer as sent, so the relay can pass it on
// unchanged when no other credential takes the call. A successful answer is
// passed through as it arrives, and a copy is parsed synchronously for thought
// signature ownership, quota, catalog mappings, project and token usage. An
// error frame inside an HTTP 200 generate answer goes through the risk guards;
// when it suspends the account (TOS_VIOLATION, VALIDATION_REQUIRED) the call
// also fails after its bytes were passed on, so the auth manager handles it
// like the same error sent as an HTTP 403.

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
	pt           *cliproxyexecutor.PassthroughRequest
	auth         *cliproxyauth.Auth
	model        string
	generate     bool
	stream       bool
	crossAccount bool
	mutated      bool
	reporter     *helps.UsageReporter
	release      func()
}

func (e *AntigravityExecutor) executePassthrough(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (resp cliproxyexecutor.Response, err error) {
	call := e.newPassthroughCall(ctx, auth, req, opts, false)
	if call.reporter != nil {
		defer call.reporter.TrackFailure(ctx, &err)
	}
	defer call.release()
	cacheableControl := call.pt != nil && call.auth != nil &&
		call.pt.Method == http.MethodGet && len(call.pt.Body) == 0 &&
		antigravityrelay.IsCacheableControlPlaneCall(call.pt.API, call.pt.Call)
	if cacheableControl {
		if antigravityInTOSPause(e.cfg, call.auth) {
			return resp, newAntigravityTOSPauseStatusErr()
		}
		if errQuarantine := e.checkAntigravityNetworkQuarantine(ctx, call.auth, call.pt.Header); errQuarantine != nil {
			return resp, errQuarantine
		}
		if cachedHdr, cachedBody, ok := antigravityrelay.LookupControlPlaneCache(call.auth.ID, call.pt.API, call.pt.Call, call.pt.RawQuery, time.Now()); ok {
			if call.pt.Response != nil {
				call.pt.Response(http.StatusOK, cachedHdr.Clone())
			}
			return cliproxyexecutor.Response{Payload: cachedBody, Headers: cachedHdr}, nil
		}
	}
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
		if call.generate && call.auth != nil {
			helps.RecordRelayResponseThoughtSignatures(observeCtx, antigravitySignatureOwnershipScope(call.auth), decoded, false)
		}
		failure := e.passthroughInBandError(observeCtx, call, httpResp.Header, decoded, true)
		e.observePassthroughAnswer(observeCtx, call, decoded, failure)
		if terminal, ok := passthroughTerminalFailure(failure); ok {
			return resp, antigravityPassthroughError{statusErr: terminal, status: httpResp.StatusCode, header: httpResp.Header.Clone(), body: body}
		}
		if cacheableControl && failure == nil && httpResp.StatusCode == http.StatusOK {
			antigravityrelay.StoreControlPlaneCache(call.auth.ID, call.pt.API, call.pt.Call, call.pt.RawQuery, httpResp.Header, body, time.Now())
		}
	} else if call.generate {
		logAntigravityRelayDecodeFailure(call, httpResp.Header, httpResp.Header.Get("Content-Encoding"), len(body), true, nil, nil)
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
	if call.pt != nil {
		ptMeta := *call.pt
		ptMeta.Body = nil
		call.pt = &ptMeta
	}
	encoding := httpResp.Header.Get("Content-Encoding")
	publishCtx := context.WithoutCancel(ctx)
	// failure and thought-signature/project recording run synchronously on the
	// reading goroutine before Read returns EOF or Close returns, so Turn 2
	// never races with signature ownership or project capture.
	var failure *statusErr
	var lastReadErr error
	var bytesRead int64
	observed := false
	var body io.ReadCloser
	if call.generate {
		sigScope := ""
		if call.auth != nil {
			sigScope = antigravitySignatureOwnershipScope(call.auth)
		}
		body = helps.ObserveRelaySSEStream(httpResp.Body, helps.RelaySSEObserverOptions{
			ContentEncoding: encoding,
			SignatureCtx:    publishCtx,
			SignatureScope:  sigScope,
		}, func(obs helps.RelaySSEObservation) {
			observed = true
			if !obs.DecodeOK {
				logAntigravityRelayDecodeFailure(call, httpResp.Header, encoding, int(obs.RawBytes), obs.Complete, lastReadErr, ctx.Err())
				return
			}
			if obs.ErrorFrame != nil {
				failure = e.classifyPassthroughInBandErrorFrame(publishCtx, call, httpResp.Header, obs.ErrorFrame, obs.Usage, obs.HasUsage, obs.Complete)
			}
			if !obs.Complete {
				if failure != nil {
					if call.reporter != nil {
						call.reporter.PublishFailureWithDetail(publishCtx, obs.Usage, *failure)
					}
				} else {
					logAntigravityRelayIncompleteStream(call, httpResp.Header, httpResp.Trailer, encoding, int(obs.RawBytes), lastReadErr, ctx.Err())
				}
				return
			}
			if failure == nil {
				logAntigravityRelayGRPCErrorTrailer(call, httpResp.Header, httpResp.Trailer)
			}
			if call.reporter == nil {
				return
			}
			if failure != nil {
				call.reporter.PublishFailureWithDetail(publishCtx, obs.Usage, *failure)
				return
			}
			if obs.HasUsage {
				call.reporter.Publish(publishCtx, obs.Usage)
				return
			}
			call.reporter.EnsurePublished(publishCtx)
		})
	} else {
		body = helps.ObserveRelayBody(httpResp.Body, func(copied []byte, complete bool) {
			observed = true
			decoded, ok := helps.DecodeRelayBody(copied, encoding)
			if !ok {
				return
			}
			failure = e.passthroughInBandError(publishCtx, call, httpResp.Header, decoded, complete)
			if !complete {
				return
			}
			e.observePassthroughAnswer(publishCtx, call, decoded, failure)
		})
	}
	out := make(chan cliproxyexecutor.StreamChunk)
	releaseOwned = true
	go func() {
		defer close(out)
		defer call.release()
		defer func() {
			if errClose := body.Close(); errClose != nil {
				log.Debugf("antigravity relay: close stream body: %v", errClose)
			}
			if !observed && bytesRead > 0 && call.generate {
				details := []string{
					fmt.Sprintf("api=%s", call.pt.API),
					fmt.Sprintf("call=%s", call.pt.Call),
					fmt.Sprintf("stream=%t", call.stream),
					fmt.Sprintf("bytes_read=%d", bytesRead),
				}
				if enc := strings.TrimSpace(encoding); enc != "" {
					details = append(details, fmt.Sprintf("content_encoding=%s", enc))
				}
				details = appendAntigravityRelayHeaderDiagnostics(details, httpResp.Header)
				antigravityRelayLogEntry(call).Warnf("antigravity relay: stream response exceeded observation copy limit | %s", strings.Join(details, " "))
			}
		}()
		buf := make([]byte, 32<<10)
		for {
			n, errRead := body.Read(buf)
			if n > 0 {
				bytesRead += int64(n)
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
				lastReadErr = errRead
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
	model := strings.TrimSpace(req.Model)
	if model == "" && pt != nil && pt.API != antigravityrelay.APIUserinfo {
		model = antigravityrelay.ExtractRequestModel(pt.API, pt.Body)
	}
	call := &antigravityPassthroughCall{
		pt:           pt,
		auth:         auth,
		model:        model,
		generate:     pt.API != antigravityrelay.APIUserinfo && antigravityrelay.GenerateMethod(pt.Call),
		stream:       stream,
		crossAccount: isAntigravityCrossAccountFailover(opts, req),
		release:      func() {},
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
	// Enforce the network breaker on every relayed endpoint (not only generate
	// calls) so a quarantined exit IP stops all Cloud Code, AICode and userinfo
	// traffic immediately.
	if errQuarantine := e.checkAntigravityNetworkQuarantine(ctx, call.auth, pt.Header); errQuarantine != nil {
		return nil, errQuarantine
	}
	token, usingAICode, errToken := e.passthroughAccessToken(ctx, call)
	if errToken != nil {
		return nil, errToken
	}
	target, errTarget := e.passthroughURL(pt)
	if errTarget != nil {
		return nil, errTarget
	}
	reqHeaders := pt.Header.Clone()
	body := pt.Body
	if pt.API == antigravityrelay.APICloudCode || pt.API == antigravityrelay.APIAICode {
		targetProject := antigravityrelay.Project(call.auth.ID)
		if targetProject == "" {
			targetProject = antigravityProjectIDFromAuth(call.auth)
		}
		preparedBody, mutated, errPrepare := helps.PrepareAntigravityRelayRequest(ctx, body, helps.AntigravityRelayPrepareParams{
			API:                   pt.API,
			Call:                  pt.Call,
			AuthID:                call.auth.ID,
			Scope:                 antigravitySignatureOwnershipScope(call.auth),
			TargetProject:         targetProject,
			Model:                 call.model,
			CrossAccount:          call.crossAccount,
			Generate:              call.generate,
			StripCredits:          e.cfg == nil || !e.cfg.QuotaExceeded.AntigravityCredits,
			Header:                reqHeaders,
			OmitUserProjectHeader: helps.ShouldOmitAntigravityUserProjectHeader(call.auth, target),
		})
		if errPrepare != nil {
			if errors.Is(errPrepare, helps.ErrAntigravityRelayUnverifiedSignature) {
				return nil, statusErr{
					code:          http.StatusBadRequest,
					msg:           errPrepare.Error(),
					requestScoped: true,
					requestStop:   true,
				}
			}
			return nil, errPrepare
		}
		call.mutated = mutated
		if mutated {
			log.WithField("auth_id", call.auth.ID).Debug("antigravity relay: isolated request fields for target credential")
		}
		body = preparedBody
	}
	if call.generate {
		release, errRisk := e.admitAntigravityRiskAttempt(ctx, call.auth, body, reqHeaders, call.reporter)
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

	retried401 := false
	for attempt := 0; ; attempt++ {
		httpReq, errReq := newPassthroughHTTPRequest(ctx, pt, reqHeaders, target, token, body)
		if errReq != nil {
			return nil, errReq
		}
		if pt.API == antigravityrelay.APICloudCode {
			httpReq.Header.Del(antigravity.AccountTrackHeader)
			helps.ApplyAntigravityAccountTrack(httpReq, call.auth)
		}
		cliproxyauth.RecordAntigravityBusinessExecutionAttempt(ctx, antigravityAuthID(call.auth))
		httpResp, errDo := (helps.StreamRequestClient{Client: &traced}).Do(httpReq)
		if errDo != nil {
			return nil, errDo
		}
		if httpResp.StatusCode < http.StatusBadRequest {
			clearAntigravityTransientNotFoundBackoff(call.auth, call.model)
			httpResp.Request = nil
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
		if httpResp.StatusCode == http.StatusUnauthorized && usingAICode && !retried401 &&
			e.shouldAttemptAntigravity401RefreshRetry(ctx, call.auth, httpResp.Header.Get("Content-Type"), decoded, false) {
			retried401 = true
			newToken, updatedAuth, errRefresh := e.forceRefreshAntigravityTokenOn401(ctx, call.auth, true, token)
			if errRefresh == nil && strings.TrimSpace(newToken) != "" {
				token = newToken
				if updatedAuth != nil {
					call.auth = updatedAuth
				}
				continue
			}
			if retErr, ok := antigravity401RefreshErrorToReturn(errRefresh); ok {
				return nil, retErr
			}
		}
		if !antigravity.IsAntigravityTransientNotFoundError(httpResp.StatusCode, decoded) {
			if retryable, retryAfter := e.shouldAntigravitySameAuthMicroRetry(ctx, call.auth, httpResp.StatusCode, httpResp.Header, decoded); retryable && attempt < helps.AntigravityMaxTPURetriesFor(ctx) {
				backoff := helps.AntigravityTPURetryBackoff(attempt, retryAfter)
				log.Debugf("antigravity relay: same-auth micro-retry %d/%d on status %d (backoff=%s)", attempt+1, helps.AntigravityMaxTPURetriesFor(ctx), httpResp.StatusCode, backoff)
				if errSleep := antigravityTPURetrySleep(ctx, backoff); errSleep != nil {
					return nil, errSleep
				}
				continue
			}
		}
		var failedAICode []string
		if usingAICode {
			failedAICode = []string{token}
		}
		classified := e.applyAntigravityUpstreamError(ctx, call.auth, call.model, false, antigravityReasoningReplayScope{}, httpResp.StatusCode, httpResp.Header, decoded, failedAICode...)
		classified = annotateAntigravityUnauthorizedError(classified, httpResp.StatusCode, retried401, usingAICode, httpResp.Header.Get("Content-Type"), decoded, false)
		var se statusErr
		if !errors.As(classified, &se) {
			return nil, classified
		}
		if httpResp.StatusCode == http.StatusUnauthorized {
			log.WithField("auth_id", call.auth.ID).Debug("antigravity relay: upstream rejected the access token")
		} else {
			logAntigravityRelayHTTPError(call, httpResp.StatusCode, httpResp.Header, decoded, len(raw), okDecode)
		}
		if se.validationRequired || se.tosViolation || httpResp.StatusCode == http.StatusPaymentRequired || se.riskClass == riskguard.ClassFingerprint {
			// A relayed session stays on its credential for terminal account,
			// billing, or fingerprint-429 denials instead of rotating to another
			// account; the auth manager refuses the session's later calls locally.
			se.requestStop = true
			if se.riskClass == riskguard.ClassFingerprint {
				se.requestScoped = true
				se.retryAfter = nil
			}
		}
		if antigravity.IsAntigravityTransientNotFoundError(httpResp.StatusCode, decoded) {
			// Google Cloud Code sporadically returns a generic 404
			// ("Requested entity was not found.") on valid, active models (even
			// mid-session), and the official agy CLI retries it immediately.
			// Keep it request-scoped so it never imposes a 12-hour model
			// cooldown or rotates the session off a healthy account — except
			// when the selected account is a free-tier credential or has not
			// yet had its model catalog observed (which may genuinely lack a
			// paid model).
			se.requestScoped = true
			se.retryAfter = nil
			if isFree, knownFree := antigravityrelay.IsFreeTier(call.auth.ID); knownFree && !isFree && antigravityrelay.HasObservedCatalog(call.auth.ID) {
				se.requestStop = true
			}
		}
		return nil, antigravityPassthroughError{statusErr: se, status: httpResp.StatusCode, header: httpResp.Header.Clone(), body: raw}
	}
}

// passthroughAccessToken returns the token the call carries: the credential's
// access token, refreshed through the executor's token code when it is about
// to expire, or for aicode the downscoped aicode token upstream's own aicode
// requests use. When an OAuth credential with a refresh_token lacks the aicode
// scope, a local 403 ACCESS_TOKEN_SCOPE_INSUFFICIENT is returned rather than
// sending an unscoped broad token to aicode.googleapis.com.
func (e *AntigravityExecutor) passthroughAccessToken(ctx context.Context, call *antigravityPassthroughCall) (string, bool, error) {
	token, updated, _, errToken := e.ensureAccessTokenWithOptions(ctx, call.auth, false)
	if errToken != nil {
		return "", false, errToken
	}
	if updated != nil {
		call.auth = updated
	}
	if call.pt.API != antigravityrelay.APIAICode {
		return token, false, nil
	}
	aicodeToken, errAICode := e.ensureAICodeAccessToken(ctx, call.auth)
	if errAICode != nil {
		if errors.Is(errAICode, errAICodeScopeMissing) {
			if strings.TrimSpace(metaStringValue(call.auth.Metadata, "refresh_token")) == "" {
				return token, false, nil
			}
			const scopeErrBody = `{"error":{"code":403,"message":"Request had insufficient authentication scopes.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}`
			return "", false, antigravityPassthroughError{
				statusErr: statusErr{
					code:          http.StatusForbidden,
					msg:           scopeErrBody,
					requestScoped: true,
					requestStop:   true,
				},
				status: http.StatusForbidden,
				header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}},
				body:   []byte(scopeErrBody),
			}
		}
		return "", false, errAICode
	}
	return aicodeToken, true, nil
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

func newPassthroughHTTPRequest(ctx context.Context, pt *cliproxyexecutor.PassthroughRequest, headers http.Header, target, token string, body []byte) (*http.Request, error) {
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
	antigravityrelay.CopyRequestHeaders(httpReq.Header, headers)
	httpReq.Header.Set("Authorization", "Bearer "+token)
	return httpReq, nil
}

// passthroughInBandError returns the error frame an HTTP 200 generate answer
// carries (the JSON body's "error", or the first server-sent event with one),
// classified and passed through the risk guards, or nil.
func (e *AntigravityExecutor) passthroughInBandError(ctx context.Context, call *antigravityPassthroughCall, header http.Header, body []byte, complete bool) *statusErr {
	if !call.generate {
		return nil
	}
	frame := helps.RelayErrorFrame(body, call.stream)
	if frame == nil {
		return nil
	}
	detail, hasUsage := helps.RelayUsage(body, call.stream)
	return e.classifyPassthroughInBandErrorFrame(ctx, call, header, frame, detail, hasUsage, complete)
}

func (e *AntigravityExecutor) classifyPassthroughInBandErrorFrame(
	ctx context.Context,
	call *antigravityPassthroughCall,
	header http.Header,
	frame []byte,
	detail usage.Detail,
	hasUsage bool,
	complete bool,
) *statusErr {
	if !call.generate || len(frame) == 0 {
		return nil
	}
	errorResult, okErr := extractAntigravityInBandError(frame)
	if !okErr {
		return nil
	}
	status := antigravityInBandErrorStatusCode(errorResult)
	logAntigravityRelayInBandError(call, header, status, frame, detail, hasUsage, complete)
	failure := e.applyAntigravityRiskGuards(ctx, call.auth, newAntigravityStatusErr(status, frame))
	return &failure
}

const antigravityRelayErrorLogLimit = 2048

func antigravityRelayLogEntry(call *antigravityPassthroughCall) *log.Entry {
	fields := log.Fields{
		"auth_id": antigravityAuthID(call.auth),
	}
	if strings.TrimSpace(call.model) != "" {
		fields["model"] = call.model
	}
	return log.WithFields(fields)
}

func appendAntigravityRelayHeaderDiagnostics(details []string, header http.Header) []string {
	if traceID := antigravityHeaderValue(header, "X-Cloudaicompanion-Trace-Id"); traceID != "" {
		details = append(details, fmt.Sprintf("trace_id=%s", traceID))
	}
	if sherlogLink := antigravityHeaderValue(header, "X-Goog-Sherlog-Link"); sherlogLink != "" {
		details = append(details, fmt.Sprintf("sherlog_link=%q", sherlogLink))
	}
	return details
}

func logAntigravityRelayInBandError(call *antigravityPassthroughCall, header http.Header, errorStatus int, frame []byte, detail usage.Detail, hasUsage bool, complete bool) {
	rpcStatus, summary := helps.CompactRelayErrorSummary(frame, antigravityRelayErrorLogLimit)
	details := []string{
		fmt.Sprintf("api=%s", call.pt.API),
		fmt.Sprintf("call=%s", call.pt.Call),
		fmt.Sprintf("stream=%t", call.stream),
		fmt.Sprintf("complete=%t", complete),
		fmt.Sprintf("cross_account=%t", call.crossAccount),
		fmt.Sprintf("mutated=%t", call.mutated),
		fmt.Sprintf("http_status=%d", http.StatusOK),
		fmt.Sprintf("error_status=%d", errorStatus),
	}
	if rpcStatus != "" {
		details = append(details, fmt.Sprintf("rpc_status=%s", rpcStatus))
	}
	if hasUsage {
		details = append(details,
			fmt.Sprintf("input_tokens=%d", detail.InputTokens),
			fmt.Sprintf("cached_tokens=%d", detail.CachedTokens),
			fmt.Sprintf("output_tokens=%d", detail.OutputTokens),
		)
	}
	details = appendAntigravityRelayHeaderDiagnostics(details, header)
	if summary != "" {
		details = append(details, fmt.Sprintf("error_body=%s", summary))
	}
	antigravityRelayLogEntry(call).Warnf("antigravity relay: upstream returned in-band error frame | %s", strings.Join(details, " "))
}

func logAntigravityRelayHTTPError(call *antigravityPassthroughCall, httpStatus int, header http.Header, decoded []byte, rawBytes int, okDecode bool) {
	rpcStatus, summary := helps.CompactRelayErrorSummary(decoded, antigravityRelayErrorLogLimit)
	details := []string{
		fmt.Sprintf("api=%s", call.pt.API),
		fmt.Sprintf("call=%s", call.pt.Call),
		fmt.Sprintf("stream=%t", call.stream),
		fmt.Sprintf("cross_account=%t", call.crossAccount),
		fmt.Sprintf("mutated=%t", call.mutated),
		fmt.Sprintf("http_status=%d", httpStatus),
	}
	if rpcStatus != "" {
		details = append(details, fmt.Sprintf("rpc_status=%s", rpcStatus))
	}
	details = appendAntigravityRelayHeaderDiagnostics(details, header)
	if summary != "" {
		details = append(details, fmt.Sprintf("error_body=%s", summary))
	} else if !okDecode && rawBytes > 0 {
		details = append(details,
			fmt.Sprintf("content_encoding=%s", strings.TrimSpace(header.Get("Content-Encoding"))),
			fmt.Sprintf("raw_bytes=%d", rawBytes),
		)
	}
	entry := antigravityRelayLogEntry(call)
	if httpStatus == http.StatusTooManyRequests {
		entry.Infof("antigravity relay: upstream returned HTTP 429 | %s", strings.Join(details, " "))
		return
	}
	entry.Warnf("antigravity relay: upstream returned HTTP error | %s", strings.Join(details, " "))
}

func logAntigravityRelayDecodeFailure(call *antigravityPassthroughCall, header http.Header, contentEncoding string, bytesCopied int, complete bool, readErr, ctxErr error) {
	details := []string{
		fmt.Sprintf("api=%s", call.pt.API),
		fmt.Sprintf("call=%s", call.pt.Call),
		fmt.Sprintf("stream=%t", call.stream),
		fmt.Sprintf("complete=%t", complete),
		fmt.Sprintf("content_encoding=%s", strings.TrimSpace(contentEncoding)),
		fmt.Sprintf("bytes_copied=%d", bytesCopied),
	}
	details = appendAntigravityRelayHeaderDiagnostics(details, header)
	if readErr != nil {
		details = append(details, fmt.Sprintf("read_err=%q", readErr.Error()))
	}
	if ctxErr != nil {
		details = append(details, fmt.Sprintf("ctx_err=%q", ctxErr.Error()))
	}
	antigravityRelayLogEntry(call).Warnf("antigravity relay: failed to decode response body for observation | %s", strings.Join(details, " "))
}

func logAntigravityRelayIncompleteStream(call *antigravityPassthroughCall, header, trailer http.Header, contentEncoding string, bytesCopied int, readErr, ctxErr error) {
	grpcStatus := antigravityHeaderValue(trailer, "Grpc-Status")
	grpcMessage := antigravityHeaderValue(trailer, "Grpc-Message")
	details := []string{
		fmt.Sprintf("api=%s", call.pt.API),
		fmt.Sprintf("call=%s", call.pt.Call),
		fmt.Sprintf("stream=%t", call.stream),
		"complete=false",
		fmt.Sprintf("bytes_copied=%d", bytesCopied),
	}
	if enc := strings.TrimSpace(contentEncoding); enc != "" {
		details = append(details, fmt.Sprintf("content_encoding=%s", enc))
	}
	details = appendAntigravityRelayHeaderDiagnostics(details, header)
	if readErr != nil {
		details = append(details, fmt.Sprintf("read_err=%q", readErr.Error()))
	}
	if ctxErr != nil {
		details = append(details, fmt.Sprintf("ctx_err=%q", ctxErr.Error()))
	}
	if grpcStatus != "" {
		details = append(details, fmt.Sprintf("grpc_status=%s", grpcStatus))
	}
	if grpcMessage != "" {
		details = append(details, fmt.Sprintf("grpc_message=%q", grpcMessage))
	}
	entry := antigravityRelayLogEntry(call)
	if (readErr != nil && ctxErr == nil) || isNonZeroGRPCStatus(grpcStatus) {
		entry.Warnf("antigravity relay: upstream stream ended before EOF | %s", strings.Join(details, " "))
		return
	}
	entry.Infof("antigravity relay: stream closed before EOF | %s", strings.Join(details, " "))
}

func logAntigravityRelayGRPCErrorTrailer(call *antigravityPassthroughCall, header, trailer http.Header) {
	grpcStatus := antigravityHeaderValue(trailer, "Grpc-Status")
	if !isNonZeroGRPCStatus(grpcStatus) {
		return
	}
	details := []string{
		fmt.Sprintf("api=%s", call.pt.API),
		fmt.Sprintf("call=%s", call.pt.Call),
		fmt.Sprintf("stream=%t", call.stream),
		fmt.Sprintf("grpc_status=%s", grpcStatus),
	}
	details = appendAntigravityRelayHeaderDiagnostics(details, header)
	if grpcMessage := antigravityHeaderValue(trailer, "Grpc-Message"); grpcMessage != "" {
		details = append(details, fmt.Sprintf("grpc_message=%q", grpcMessage))
	}
	antigravityRelayLogEntry(call).Warnf("antigravity relay: upstream stream returned gRPC error trailer | %s", strings.Join(details, " "))
}

func isNonZeroGRPCStatus(status string) bool {
	s := strings.TrimSpace(status)
	return s != "" && s != "0" && !strings.EqualFold(s, "OK")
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

// observePassthroughAnswer reads the decoded copy of a successful answer:
// quota, catalog mappings and project from Cloud Code and AICode control-plane
// calls, and the token usage of generate calls, recorded as a failure when the
// answer carried an in-band error frame.
func (e *AntigravityExecutor) observePassthroughAnswer(ctx context.Context, call *antigravityPassthroughCall, body []byte, failure *statusErr) {
	if (call.pt.API == antigravityrelay.APICloudCode || call.pt.API == antigravityrelay.APIAICode) && call.auth != nil {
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
