package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// PeerCoordinator is the minimal control-plane interface required by PeerExecutor.
// *peer.Manager satisfies this interface.
type PeerCoordinator interface {
	ServerID() string
	EffectiveMaxHops() int
	HandleInlineResponse(peerID, authID string, hdr http.Header, statusCode int)
	ReportTransportFailure(peerID string, err error)
}

const peerErrorBodyLimit = 4 << 20

// peerPassthroughError wraps an upstream HTTP error from a peer for passthrough
// protocols (such as Antigravity relay) so callers can forward the exact error body.
type peerPassthroughError struct {
	statusErr
	status int
	header http.Header
	body   []byte
}

func (e peerPassthroughError) Unwrap() error { return e.statusErr }

func (e peerPassthroughError) UpstreamResponse() (int, http.Header, []byte) {
	status := e.status
	if status == 0 {
		status = e.statusErr.code
	}
	return status, e.header.Clone(), bytes.Clone(e.body)
}

// PeerExecutor forwards provider executions to a linked remote CLIProxyAPI peer
// without sharing or handling raw upstream credentials.
type PeerExecutor struct {
	cfg   *config.Config
	coord PeerCoordinator
}

// NewPeerExecutor constructs a peer forwarding executor.
func NewPeerExecutor(cfg *config.Config, coord PeerCoordinator) *PeerExecutor {
	return &PeerExecutor{cfg: cfg, coord: coord}
}

// Identifier returns the canonical executor identifier ("peer").
func (e *PeerExecutor) Identifier() string {
	return coreauth.PeerExecutorIdentifier
}

// Refresh is a no-op because remote peers own and refresh their own upstream credentials.
func (e *PeerExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}

// Execute forwards a non-streaming request to the selected peer account.
func (e *PeerExecutor) Execute(ctx context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return e.executeUnary(ctx, auth, req, opts, false)
}

// CountTokens forwards a token counting request to the selected peer account.
func (e *PeerExecutor) CountTokens(ctx context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return e.executeUnary(ctx, auth, req, opts, true)
}

// ExecuteStream forwards a streaming request to the selected peer account.
func (e *PeerExecutor) ExecuteStream(ctx context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	httpReq, peerID, errBuild := e.buildPeerHTTPRequest(ctx, auth, req, opts, false)
	if errBuild != nil {
		return nil, errBuild
	}
	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	resp, errDo := httpClient.Do(httpReq)
	if errDo != nil {
		if ctx.Err() == nil && e.coord != nil {
			e.coord.ReportTransportFailure(peerID, errDo)
		}
		return nil, statusErr{
			code:               http.StatusBadGateway,
			msg:                fmt.Sprintf("peer %q transport error: %v", peerID, errDo),
			cause:              errDo,
			transientTransport: true,
		}
	}

	if e.coord != nil {
		e.coord.HandleInlineResponse(peerID, auth.ID, resp.Header, resp.StatusCode)
	}
	cleanHeaders := helps.StripPeerResponseHeaders(resp.Header)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, peerErrorBodyLimit))
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("peer executor: close error response body: %v", errClose)
		}
		return nil, buildPeerHTTPError(resp.StatusCode, cleanHeaders, body, opts.Passthrough != nil)
	}

	if opts.Passthrough != nil && opts.Passthrough.Response != nil {
		opts.Passthrough.Response(resp.StatusCode, cleanHeaders.Clone())
	}

	framing := helps.DeterminePeerStreamFraming(req, opts)
	out := make(chan cliproxyexecutor.StreamChunk)
	go func() {
		defer close(out)
		defer func() {
			if errClose := resp.Body.Close(); errClose != nil {
				log.Debugf("peer executor: close stream body: %v", errClose)
			}
		}()
		errStream := helps.StreamPeerBody(ctx, resp.Body, framing, func(payload []byte) bool {
			select {
			case out <- cliproxyexecutor.StreamChunk{Payload: payload}:
				return true
			case <-ctx.Done():
				return false
			}
		})
		if errStream != nil && ctx.Err() == nil && !errors.Is(errStream, io.EOF) {
			select {
			case out <- cliproxyexecutor.StreamChunk{Err: errStream}:
			case <-ctx.Done():
			}
		}
	}()

	return &cliproxyexecutor.StreamResult{
		Headers: cleanHeaders,
		Chunks:  out,
	}, nil
}

// HttpRequest injects the peer bearer token and executes a direct HTTP request.
func (e *PeerExecutor) HttpRequest(ctx context.Context, auth *coreauth.Auth, req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, fmt.Errorf("peer executor: request is nil")
	}
	if auth == nil || !auth.IsPeer() {
		return nil, statusErr{code: http.StatusInternalServerError, msg: "peer executor requires peer auth"}
	}
	cloned := req.Clone(ctx)
	if token := auth.PeerToken(); token != "" {
		cloned.Header.Set("Authorization", "Bearer "+token)
	}
	if errHop := e.applyPeerHopHeaders(ctx, auth, cloned.Header); errHop != nil {
		return nil, errHop
	}
	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	resp, errDo := httpClient.Do(cloned)
	if errDo != nil {
		if ctx.Err() == nil && e.coord != nil {
			e.coord.ReportTransportFailure(auth.PeerID(), errDo)
		}
		return nil, errDo
	}
	if e.coord != nil {
		e.coord.HandleInlineResponse(auth.PeerID(), auth.ID, resp.Header, resp.StatusCode)
	}
	return resp, nil
}

func (e *PeerExecutor) executeUnary(ctx context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, isCountTokens bool) (cliproxyexecutor.Response, error) {
	httpReq, peerID, errBuild := e.buildPeerHTTPRequest(ctx, auth, req, opts, isCountTokens)
	if errBuild != nil {
		return cliproxyexecutor.Response{}, errBuild
	}
	httpClient := helps.NewProxyAwareHTTPClient(ctx, e.cfg, auth, 0)
	resp, errDo := httpClient.Do(httpReq)
	if errDo != nil {
		if ctx.Err() == nil && e.coord != nil {
			e.coord.ReportTransportFailure(peerID, errDo)
		}
		return cliproxyexecutor.Response{}, statusErr{
			code:               http.StatusBadGateway,
			msg:                fmt.Sprintf("peer %q transport error: %v", peerID, errDo),
			cause:              errDo,
			transientTransport: true,
		}
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("peer executor: close response body: %v", errClose)
		}
	}()

	if e.coord != nil {
		e.coord.HandleInlineResponse(peerID, auth.ID, resp.Header, resp.StatusCode)
	}
	cleanHeaders := helps.StripPeerResponseHeaders(resp.Header)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, peerErrorBodyLimit))
		return cliproxyexecutor.Response{}, buildPeerHTTPError(resp.StatusCode, cleanHeaders, body, opts.Passthrough != nil)
	}

	body, errRead := io.ReadAll(resp.Body)
	if errRead != nil {
		return cliproxyexecutor.Response{}, errRead
	}
	if opts.Passthrough != nil && opts.Passthrough.Response != nil {
		opts.Passthrough.Response(resp.StatusCode, cleanHeaders.Clone())
	}
	return cliproxyexecutor.Response{
		Payload: body,
		Headers: cleanHeaders,
	}, nil
}

func (e *PeerExecutor) buildPeerHTTPRequest(ctx context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, isCountTokens bool) (*http.Request, string, error) {
	if auth == nil || !auth.IsPeer() {
		return nil, "", statusErr{code: http.StatusInternalServerError, msg: "peer executor requires a peer auth"}
	}
	baseURL := auth.PeerURL()
	token := auth.PeerToken()
	peerID := auth.PeerID()
	if baseURL == "" || token == "" {
		return nil, peerID, statusErr{code: http.StatusBadGateway, msg: fmt.Sprintf("peer %q missing url or token", peerID)}
	}

	target := helps.BuildPeerTargetRequest(baseURL, req, opts, isCountTokens)
	var bodyReader io.Reader
	if len(target.Body) > 0 {
		bodyReader = bytes.NewReader(target.Body)
	}
	httpReq, errReq := http.NewRequestWithContext(ctx, target.Method, target.URL, bodyReader)
	if errReq != nil {
		return nil, peerID, errReq
	}

	if opts.Passthrough != nil && opts.Passthrough.Header != nil {
		helps.CopyPeerForwardHeaders(httpReq.Header, opts.Passthrough.Header)
	}
	if opts.Headers != nil {
		helps.CopyPeerForwardHeaders(httpReq.Header, opts.Headers)
	}
	if target.ContentType != "" && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", target.ContentType)
	}
	if opts.Stream && httpReq.Header.Get("Accept") == "" {
		httpReq.Header.Set("Accept", "text/event-stream")
	}

	httpReq.Header.Set("Authorization", "Bearer "+token)
	if errHop := e.applyPeerHopHeaders(ctx, auth, httpReq.Header); errHop != nil {
		return nil, peerID, errHop
	}
	return httpReq, peerID, nil
}

func (e *PeerExecutor) applyPeerHopHeaders(ctx context.Context, auth *coreauth.Auth, hdr http.Header) error {
	if routeID := auth.PeerRouteID(); routeID != "" {
		hdr.Set(peer.HeaderPeerTarget, routeID)
	}

	scope := coreauth.PeerScopeFromContext(ctx)
	var path []string
	if scope != nil && len(scope.TraversedPath) > 0 {
		path = append(path, scope.TraversedPath...)
	}
	localServerID := ""
	maxHops := config.DefaultPeerMaxHops
	if e.coord != nil {
		localServerID = strings.TrimSpace(e.coord.ServerID())
		if mh := e.coord.EffectiveMaxHops(); mh > 0 {
			maxHops = mh
		}
	}
	if localServerID != "" {
		path = peer.AppendPath(path, localServerID)
	}
	if len(path) > 0 {
		hdr.Set(peer.HeaderPeerPath, peer.FormatPathHeader(path))
	}

	hopLimit := maxHops
	if scope != nil && scope.HopLimit > 0 {
		hopLimit = scope.HopLimit - 1
	}
	if hopLimit <= 0 {
		return statusErr{
			code: http.StatusLoopDetected,
			msg:  "peer forwarding hop limit exceeded",
		}
	}
	hdr.Set(peer.HeaderPeerHopLimit, strconv.Itoa(hopLimit))
	return nil
}

func buildPeerHTTPError(statusCode int, headers http.Header, body []byte, passthrough bool) error {
	retryAfter := helps.ParseRetryAfterHeader(headers, time.Now())
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(statusCode)
	}
	se := statusErr{
		code:       statusCode,
		msg:        msg,
		retryAfter: retryAfter,
	}
	// Preserve client-error semantics for non-auth 4xx errors so we don't mistakenly
	// put a healthy peer account into cooldown on malformed user payloads.
	if statusCode == http.StatusBadRequest || statusCode == http.StatusUnprocessableEntity || statusCode == http.StatusRequestEntityTooLarge {
		se.requestScoped = true
	}
	if passthrough {
		return peerPassthroughError{
			statusErr: se,
			status:    statusCode,
			header:    headers,
			body:      body,
		}
	}
	return se
}
