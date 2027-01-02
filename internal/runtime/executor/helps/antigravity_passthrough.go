package helps

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// ErrAntigravityRelayUnverifiedSignature is returned when a relayed generate
// request still carries a thoughtSignature not owned by the target credential
// after scrubbing.
var ErrAntigravityRelayUnverifiedSignature = errors.New("Antigravity thought signature ownership could not be verified")

// relayCopyLimit bounds the copy of a relayed response kept for parsing; a
// larger response is passed through without being parsed.
const (
	relayCopyLimit             = 16 << 20
	relayStreamMaxEventBytes   = 4 << 20  // 4 MiB cap per individual SSE line or multiline JSON event
	relayStreamRetainLineCap   = 64 << 10 // release line buffer backing array after any >64 KiB line
	relayStreamDecodeChunkSize = 32 << 10 // 32 KiB streaming decompression chunk
)

// RelaySSEObservation summarizes everything extracted incrementally from a
// streamed Antigravity generate response without retaining the response body.
type RelaySSEObservation struct {
	Usage        usage.Detail
	HasUsage     bool
	ErrorFrame   []byte
	RawBytes     int64
	DecodedBytes int64
	DecodeOK     bool
	Complete     bool
}

// RelaySSEObserverOptions configures incremental SSE stream observation.
type RelaySSEObserverOptions struct {
	ContentEncoding string
	SignatureCtx    context.Context
	SignatureScope  string
}

// ObserveRelaySSEStream wraps body, returning every byte unchanged to its
// reader while incrementally decompressing (if Content-Encoding is declared)
// and parsing SSE frames for token usage, thought signatures, and the first
// in-band error frame. When the stream reaches io.EOF or Close, done runs
// synchronously before Read or Close returns.
func ObserveRelaySSEStream(body io.ReadCloser, opts RelaySSEObserverOptions, done func(RelaySSEObservation)) io.ReadCloser {
	if body == nil || done == nil {
		return body
	}
	trimmedEnc := strings.TrimSpace(opts.ContentEncoding)
	compressed := trimmedEnc != "" && !strings.EqualFold(trimmedEnc, "identity")
	sigCtx := opts.SignatureCtx
	if sigCtx == nil {
		sigCtx = context.Background()
	}
	return &relayObservedSSEBody{
		body:       body,
		encoding:   trimmedEnc,
		compressed: compressed,
		done:       done,
		parser: relaySSEStreamParser{
			asm:      NewSSEJSONAssembler(relayStreamMaxEventBytes),
			sigCtx:   sigCtx,
			sigScope: strings.TrimSpace(opts.SignatureScope),
		},
	}
}

type relaySSEStreamParser struct {
	asm        *SSEJSONAssembler
	lineBuf    []byte
	skipLine   bool
	sigCtx     context.Context
	sigScope   string
	seenSigs   map[string]struct{}
	usage      usage.Detail
	hasUsage   bool
	errorFrame []byte
}

func (p *relaySSEStreamParser) dropOversizedLine() {
	p.processFrames(p.asm.Drain())
	p.asm.Reset()
}

func (p *relaySSEStreamParser) Write(chunk []byte) {
	for len(chunk) > 0 {
		idx := bytes.IndexByte(chunk, '\n')
		if p.skipLine {
			if idx < 0 {
				return
			}
			p.skipLine = false
			chunk = chunk[idx+1:]
			continue
		}
		if len(p.lineBuf) == 0 && idx >= 0 {
			line := chunk[:idx]
			chunk = chunk[idx+1:]
			if len(line) <= relayStreamMaxEventBytes {
				p.processLine(line)
			} else {
				p.dropOversizedLine()
			}
			continue
		}
		part := chunk
		hasNewline := false
		if idx >= 0 {
			part = chunk[:idx]
			chunk = chunk[idx+1:]
			hasNewline = true
		} else {
			chunk = nil
		}
		if len(p.lineBuf)+len(part) > relayStreamMaxEventBytes {
			p.lineBuf = nil
			p.dropOversizedLine()
			if !hasNewline {
				p.skipLine = true
			}
			continue
		}
		p.lineBuf = append(p.lineBuf, part...)
		if hasNewline {
			p.processLine(p.lineBuf)
			if cap(p.lineBuf) > relayStreamRetainLineCap {
				p.lineBuf = nil
			} else {
				p.lineBuf = p.lineBuf[:0]
			}
		}
	}
}

func (p *relaySSEStreamParser) processLine(line []byte) {
	line = bytes.TrimSuffix(line, []byte{'\r'})
	frames := p.asm.PushFrames(line)
	if len(frames) > 0 {
		p.processFrames(frames)
		return
	}
	trimmed := bytes.TrimSpace(line)
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		if detail, ok := ParseAntigravityStreamUsage(trimmed); ok {
			p.usage = detail
			p.hasUsage = true
		}
	}
}

func (p *relaySSEStreamParser) processFrames(frames [][]byte) {
	for _, frame := range frames {
		if len(frame) == 0 {
			continue
		}
		if p.sigScope != "" {
			if p.seenSigs == nil {
				p.seenSigs = make(map[string]struct{})
			}
			recordAntigravityResponseThoughtSignaturesForScopeSeen(p.sigCtx, p.sigScope, frame, p.seenSigs)
		}
		if detail, ok := ParseAntigravityStreamUsage(frame); ok {
			p.usage = detail
			p.hasUsage = true
		}
		if p.errorFrame == nil {
			if errFrame := extractRelayErrorFrame(frame); errFrame != nil {
				p.errorFrame = errFrame
			}
		}
	}
}

func (p *relaySSEStreamParser) Finish() {
	if !p.skipLine && len(p.lineBuf) > 0 {
		p.processLine(p.lineBuf)
	}
	p.lineBuf = nil
	p.processFrames(p.asm.Drain())
	p.asm.Reset()
}

type relayObservedSSEBody struct {
	body         io.ReadCloser
	encoding     string
	compressed   bool
	done         func(RelaySSEObservation)
	once         sync.Once
	mu           sync.Mutex
	closed       bool
	parser       relaySSEStreamParser
	rawBytes     int64
	decodedBytes int64
	decodeErr    error
	pw           *io.PipeWriter
	doneCh       chan struct{}
	pipeFailed   bool
}

func (b *relayObservedSSEBody) startDecoderLocked() {
	pr, pw := io.Pipe()
	doneCh := make(chan struct{})
	b.pw = pw
	b.doneCh = doneCh
	enc := b.encoding
	go func() {
		defer close(doneCh)
		defer func() { _ = pr.Close() }()
		normalized := normalizeRelayContentEncoding(enc)
		decReader, errOpen := DecodeResponseBody(pr, http.Header{"Content-Encoding": {normalized}})
		if errOpen != nil {
			b.decodeErr = errOpen
			return
		}
		defer func() {
			if errClose := decReader.Close(); errClose != nil && !errors.Is(errClose, io.EOF) && !errors.Is(errClose, io.ErrUnexpectedEOF) {
				log.Debugf("antigravity relay: close stream body decoder: %v", errClose)
			}
		}()
		buf := make([]byte, relayStreamDecodeChunkSize)
		for {
			dn, errDec := decReader.Read(buf)
			if dn > 0 {
				b.decodedBytes += int64(dn)
				b.parser.Write(buf[:dn])
			}
			if errDec != nil {
				if !errors.Is(errDec, io.EOF) {
					b.decodeErr = errDec
				}
				return
			}
		}
	}()
}

func (b *relayObservedSSEBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if n > 0 {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return n, err
		}
		b.rawBytes += int64(n)
		if !b.compressed {
			b.decodedBytes += int64(n)
			b.parser.Write(p[:n])
			b.mu.Unlock()
		} else {
			if b.pw == nil {
				b.startDecoderLocked()
			}
			pw, skip := b.pw, b.pipeFailed
			b.mu.Unlock()
			if !skip && pw != nil {
				if _, errW := pw.Write(p[:n]); errW != nil {
					b.mu.Lock()
					b.pipeFailed = true
					b.mu.Unlock()
				}
			}
		}
	}
	if err == io.EOF {
		b.finish(true)
	}
	return n, err
}

func (b *relayObservedSSEBody) Close() error {
	errClose := b.body.Close()
	b.finish(false)
	return errClose
}

func (b *relayObservedSSEBody) finish(complete bool) {
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		pw, doneCh := b.pw, b.doneCh
		b.mu.Unlock()

		if pw != nil {
			_ = pw.Close()
		}
		if doneCh != nil {
			<-doneCh
		}

		b.mu.Lock()
		b.parser.Finish()
		decodeOK := true
		if b.compressed {
			decodeOK = b.rawBytes == 0 || b.decodeErr == nil || b.decodedBytes > 0
		}
		obs := RelaySSEObservation{
			Usage:        b.parser.usage,
			HasUsage:     b.parser.hasUsage,
			ErrorFrame:   b.parser.errorFrame,
			RawBytes:     b.rawBytes,
			DecodedBytes: b.decodedBytes,
			DecodeOK:     decodeOK,
			Complete:     complete,
		}
		b.mu.Unlock()

		b.done(obs)
	})
}

// ObserveRelayBody returns body unchanged to its reader while keeping a copy.
// When the body ends (EOF or Close) done gets the copy on the goroutine that
// read or closed it, before that Read or Close returns, so the reader can act
// on what done found; done hands slow parsing to another goroutine. complete
// reports whether EOF was reached.
func ObserveRelayBody(body io.ReadCloser, done func(copied []byte, complete bool)) io.ReadCloser {
	if body == nil || done == nil {
		return body
	}
	return &relayObservedBody{body: body, done: done}
}

type relayObservedBody struct {
	body     io.ReadCloser
	copied   bytes.Buffer
	overflow bool
	done     func([]byte, bool)
	once     sync.Once
}

func (b *relayObservedBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if n > 0 && !b.overflow {
		if b.copied.Len()+n > relayCopyLimit {
			b.overflow = true
			b.copied = bytes.Buffer{}
		} else {
			b.copied.Write(p[:n])
		}
	}
	if err == io.EOF {
		b.finish(true)
	}
	return n, err
}

func (b *relayObservedBody) Close() error {
	errClose := b.body.Close()
	b.finish(false)
	return errClose
}

func (b *relayObservedBody) finish(complete bool) {
	b.once.Do(func() {
		if b.overflow {
			return
		}
		b.done(b.copied.Bytes(), complete)
	})
}

// DecodeRelayBody undoes supported Content-Encoding values (gzip, x-gzip,
// deflate, br, zstd, and stacked encodings) on a relayed body copy, retaining
// any bytes decoded before EOF when a compressed stream was truncated early.
func DecodeRelayBody(body []byte, contentEncoding string) ([]byte, bool) {
	trimmed := strings.TrimSpace(contentEncoding)
	if trimmed == "" || strings.EqualFold(trimmed, "identity") {
		return body, true
	}
	if len(body) == 0 {
		return body, true
	}
	normalized := normalizeRelayContentEncoding(trimmed)
	reader, errOpen := DecodeResponseBody(io.NopCloser(bytes.NewReader(body)), http.Header{"Content-Encoding": {normalized}})
	if errOpen != nil {
		return nil, false
	}
	defer func() {
		if errClose := reader.Close(); errClose != nil && !errors.Is(errClose, io.EOF) && !errors.Is(errClose, io.ErrUnexpectedEOF) {
			log.Debugf("antigravity relay: close body decoder: %v", errClose)
		}
	}()
	decoded, errRead := io.ReadAll(io.LimitReader(reader, relayCopyLimit))
	if errRead != nil && len(decoded) == 0 {
		return nil, false
	}
	return decoded, true
}

func normalizeRelayContentEncoding(contentEncoding string) string {
	parts := strings.Split(contentEncoding, ",")
	for i, part := range parts {
		enc := strings.TrimSpace(strings.ToLower(part))
		if enc == "x-gzip" {
			enc = "gzip"
		}
		parts[i] = enc
	}
	return strings.Join(parts, ",")
}

// RelayUsage reads the token usage of a relayed generateContent answer: the
// last usageMetadata of a server-sent event stream, or that of a single JSON
// response.
func RelayUsage(body []byte, stream bool) (usage.Detail, bool) {
	if !stream {
		detail := ParseAntigravityUsage(body)
		return detail, detail.TotalTokens > 0 || detail.InputTokens > 0 || detail.OutputTokens > 0
	}
	var last usage.Detail
	found := false
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), relayCopyLimit)
	for scanner.Scan() {
		line := scanner.Bytes()
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("data:")) {
			continue
		}
		if detail, ok := ParseAntigravityStreamUsage(line); ok {
			last, found = detail, true
		}
	}
	return last, found
}

// RelayErrorFrame returns the error payload of a relayed generateContent
// answer that the upstream sent with HTTP 200: the JSON body itself when it
// carries an error, or the first server-sent event (including multiline JSON,
// raw JSON fallback, JSON array wrappers, or flat Google RPC status frames)
// that carries one. It returns nil when the answer carries no error.
func RelayErrorFrame(body []byte, stream bool) []byte {
	if !stream {
		return extractRelayErrorFrame(body)
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), relayCopyLimit)
	asm := NewSSEJSONAssembler(relayCopyLimit)
	checkFrames := func(frames [][]byte) []byte {
		for _, payload := range frames {
			if frame := extractRelayErrorFrame(payload); frame != nil {
				return frame
			}
		}
		return nil
	}
	for scanner.Scan() {
		if frame := checkFrames(asm.PushFrames(scanner.Bytes())); frame != nil {
			return frame
		}
	}
	if frame := checkFrames(asm.Drain()); frame != nil {
		return frame
	}
	return nil
}

func extractRelayErrorFrame(payload []byte) []byte {
	unwrapped := bytes.TrimSpace(UnwrapGoogleRPCErrorObjectBytes(payload))
	if len(unwrapped) == 0 || !ojson.ValidBytes(unwrapped) {
		return nil
	}
	if relayPayloadHasError(unwrapped) {
		return bytes.Clone(unwrapped)
	}
	if relayPayloadIsFlatRPCError(unwrapped) {
		doc := ojson.NewDocString("{}")
		if errSet := doc.SetRaw("error", string(unwrapped)); errSet == nil {
			return doc.Bytes()
		}
	}
	return nil
}

func relayPayloadHasError(payload []byte) bool {
	if len(payload) == 0 || !ojson.ValidBytes(payload) {
		return false
	}
	if errorResult := ojson.GetBytesNoCopy(payload, "error"); errorResult.Exists() && errorResult.Type != ojson.Null {
		return true
	}
	if errorResult := ojson.GetBytesNoCopy(payload, "response.error"); errorResult.Exists() && errorResult.IsObject() {
		return true
	}
	return false
}

func relayPayloadIsFlatRPCError(payload []byte) bool {
	if len(payload) == 0 || payload[0] != '{' || !ojson.ValidBytes(payload) {
		return false
	}
	if ojson.GetBytesNoCopy(payload, "response").Exists() || ojson.GetBytesNoCopy(payload, "candidates").Exists() {
		return false
	}
	code := ojson.GetBytesNoCopy(payload, "code")
	if code.Type != ojson.Number || code.Int() < http.StatusBadRequest {
		return false
	}
	status := strings.TrimSpace(ojson.GetBytesNoCopy(payload, "status").String())
	message := strings.TrimSpace(ojson.GetBytesNoCopy(payload, "message").String())
	return status != "" || message != ""
}

// CompactRelayErrorSummary extracts the Google RPC status string and a single-line,
// length-bounded representation of an upstream error payload for structured logs.
// When the payload is valid JSON containing an "error" or "response.error" object,
// only that error object is returned so prompt or candidate text is never logged.
func CompactRelayErrorSummary(payload []byte, maxBytes int) (rpcStatus, summary string) {
	if maxBytes <= 0 {
		maxBytes = 2048
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return "", ""
	}
	unwrapped := bytes.TrimSpace(UnwrapGoogleRPCErrorObjectBytes(trimmed))
	raw := unwrapped
	if ojson.ValidBytes(unwrapped) {
		if errObj := ojson.GetBytesNoCopy(unwrapped, "error"); errObj.Exists() && errObj.Type != ojson.Null {
			rpcStatus = strings.TrimSpace(errObj.Get("status").String())
			if errObj.Raw != "" {
				raw = []byte(errObj.Raw)
			}
		} else if errObj := ojson.GetBytesNoCopy(unwrapped, "response.error"); errObj.Exists() && errObj.IsObject() {
			rpcStatus = strings.TrimSpace(errObj.Get("status").String())
			if errObj.Raw != "" {
				raw = []byte(errObj.Raw)
			}
		} else {
			rpcStatus = strings.TrimSpace(ojson.GetBytesNoCopy(unwrapped, "status").String())
		}
	}
	compact := strings.Join(strings.Fields(string(raw)), " ")
	if len(compact) > maxBytes {
		compact = compact[:maxBytes] + "...(truncated)"
	}
	return rpcStatus, compact
}

// RecordRelayResponseThoughtSignatures records every non-sentinel thought
// signature emitted in a relayed generateContent or streamGenerateContent
// response under scope (persisted via the signature ownership cache).
func RecordRelayResponseThoughtSignatures(ctx context.Context, scope string, body []byte, stream bool) {
	scope = strings.TrimSpace(scope)
	if scope == "" || len(body) == 0 {
		return
	}
	seen := make(map[string]struct{})
	if !stream {
		recordAntigravityResponseThoughtSignaturesForScopeSeen(ctx, scope, body, seen)
		return
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), relayCopyLimit)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(line[len("data:"):])
		if len(payload) == 0 || !ojson.ValidBytes(payload) {
			continue
		}
		recordAntigravityResponseThoughtSignaturesForScopeSeen(ctx, scope, payload, seen)
	}
}

// AntigravityRelayPrepareParams configures credential isolation for one
// relayed Cloud Code (v1internal) or AICode (v1alpha) request.
type AntigravityRelayPrepareParams struct {
	API                   string
	Call                  string
	AuthID                string
	Scope                 string
	TargetProject         string
	Model                 string
	CrossAccount          bool
	Generate              bool
	StripCredits          bool
	Header                http.Header
	OmitUserProjectHeader bool
}

var antigravityRelayCreditFields = []string{
	"enabledCreditTypes",
	"enabled_credit_types",
	"enabledCredits",
	"enabled_credits",
	"useAiCredits",
	"use_ai_credits",
	"enableAiCredits",
	"enable_ai_credits",
	"request.enabledCreditTypes",
	"request.enabled_credit_types",
	"request.enabledCredits",
	"request.enabled_credits",
	"request.useAiCredits",
	"request.use_ai_credits",
	"request.enableAiCredits",
	"request.enable_ai_credits",
}

// PrepareAntigravityRelayRequest isolates a relayed request body and headers
// to the target credential:
//   - replaces or removes foreign personal Cloud Code project IDs and
//     X-Goog-User-Project headers;
//   - tracks ownership of conversation IDs (cascade_id, root_cascade_id,
//     parent_cascade_id, fork_source_cascade_id, trajectory_id,
//     last_execution_id, request_id, requestId, sessionId, and X-Aicode-*
//     headers) and deterministically remaps foreign IDs to credential-scoped
//     UUIDv4 / FNV-1a values;
//   - scrubs foreign or unverified thoughtSignatures (Claude- and Gemini-aware)
//     and refuses to forward if any unowned signature remains.
//
// When no field needs changing (ordinary same-account turns and verified
// same-account forks), the original body bytes are returned unchanged without
// re-serialization.
func PrepareAntigravityRelayRequest(ctx context.Context, body []byte, params AntigravityRelayPrepareParams) ([]byte, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targetProject := strings.TrimSpace(params.TargetProject)
	authID := strings.TrimSpace(params.AuthID)
	scope := strings.TrimSpace(params.Scope)
	scopeHash := ""
	if scope != "" {
		scopeHash = kvstore.HashKeyPart(scope)
	}
	if targetProject != "" && authID != "" {
		antigravityrelay.RecordProjectOwner(targetProject, authID)
	}

	sanitizeRelayProjectHeader(params.Header, authID, targetProject, params.CrossAccount, params.OmitUserProjectHeader)

	if len(body) == 0 || !ojson.ValidBytes(body) {
		if scopeHash != "" && params.Header != nil {
			isolateRelayAICodeHeaders(params.Header, scopeHash, params.CrossAccount, "", "")
		}
		return body, false, nil
	}

	doc := ojson.NewDoc(body)
	mutated := false

	// Stage 1: Project isolation on Cloud Code requests.
	if params.API == antigravityrelay.APICloudCode {
		for _, field := range []string{"project", "cloudaicompanionProject"} {
			sentRes := doc.Get(field)
			if sentRes.Type != ojson.String {
				continue
			}
			sent := strings.TrimSpace(sentRes.Str)
			if sent == "" {
				continue
			}
			if targetProject != "" {
				if sent != targetProject {
					if errSet := doc.Set(field, targetProject); errSet == nil {
						mutated = true
					}
				}
				continue
			}
			if antigravityrelay.IsSharedProject(sent) {
				continue
			}
			owner := antigravityrelay.ProjectOwner(sent)
			if (owner != "" && owner != authID) || params.CrossAccount {
				if errDel := doc.Delete(field); errDel == nil {
					mutated = true
				}
			} else if owner == "" && authID != "" {
				antigravityrelay.RecordProjectOwner(sent, authID)
			}
		}
	}

	// Stage 2: Conversation, trajectory, execution, request and session ID isolation.
	idConflict := false
	stage2SigsChecked := false
	stage2SigsOwned := false
	if scopeHash != "" {
		var stage2Mutated bool
		stage2Mutated, idConflict, stage2SigsChecked, stage2SigsOwned = isolateRelayConversationIDsDoc(ctx, doc, params, scope, scopeHash)
		if stage2Mutated {
			mutated = true
		}
	}

	// Stage 3: Thought-signature scrubbing and hard ownership verification.
	if params.Generate && scope != "" {
		effectiveCrossAccount := params.CrossAccount || idConflict
		owned := stage2SigsOwned
		if !stage2SigsChecked {
			owned = AntigravityRequestSignaturesOwnedForModel(ctx, doc, scope, params.Model)
		}
		needsClaudeThoughtScrub := antigravityDocEffectiveTargetIsClaude(doc, params.Model) &&
			antigravityDocHasUnsignedClaudeThought(doc)
		if !owned || needsClaudeThoughtScrub || (effectiveCrossAccount && antigravityDocHasAnyThoughtSignature(doc)) {
			ScrubForeignAntigravityThoughtSignaturesForScopeDoc(ctx, doc, scope, params.Model, effectiveCrossAccount)
			mutated = true
			if !AntigravityRequestSignaturesOwnedForModel(ctx, doc, scope, params.Model) {
				if ctx.Err() != nil {
					return nil, false, ctx.Err()
				}
				return nil, false, ErrAntigravityRelayUnverifiedSignature
			}
		} else if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
	}

	// Stage 4: Strip credit overage opt-in fields when antigravity-credits is off
	// so relayed requests never spend account AI credits unexpectedly.
	if params.StripCredits {
		for _, field := range antigravityRelayCreditFields {
			if doc.Get(field).Exists() {
				if errDel := doc.Delete(field); errDel == nil {
					mutated = true
				}
			}
		}
	}

	if !mutated {
		return body, false, nil
	}
	return doc.Bytes(), true, nil
}

func sanitizeRelayProjectHeader(header http.Header, authID, targetProject string, crossAccount, omit bool) {
	if header == nil {
		return
	}
	if omit {
		header.Del("X-Goog-User-Project")
		return
	}
	hdrProj := strings.TrimSpace(header.Get("X-Goog-User-Project"))
	if hdrProj == "" {
		return
	}
	if targetProject != "" {
		if hdrProj != targetProject {
			header.Set("X-Goog-User-Project", targetProject)
		}
		return
	}
	if antigravityrelay.IsSharedProject(hdrProj) {
		return
	}
	owner := antigravityrelay.ProjectOwner(hdrProj)
	if (owner != "" && owner != authID) || crossAccount {
		header.Del("X-Goog-User-Project")
	} else if owner == "" && authID != "" {
		antigravityrelay.RecordProjectOwner(hdrProj, authID)
	}
}

func isolateRelayAICodeHeaders(header http.Header, scopeHash string, crossAccount bool, rawTraj, effTraj string) {
	if header == nil || scopeHash == "" {
		return
	}
	hdrTraj := strings.TrimSpace(header.Get("X-Aicode-Trajectory-Id"))
	hdrReq := strings.TrimSpace(header.Get("X-Aicode-Request-Id"))
	if hdrTraj == "" && hdrReq == "" {
		return
	}
	resolvedTraj := effTraj
	sourceTraj := rawTraj
	if hdrTraj != "" {
		sourceTraj = hdrTraj
		if hdrTraj == rawTraj && effTraj != "" {
			resolvedTraj = effTraj
		} else {
			owner := antigravityrelay.OwnerForID("trajectory", hdrTraj)
			if (owner != "" && owner != scopeHash) || (owner == "" && crossAccount) {
				resolvedTraj = antigravityrelay.RemapUUIDForScope(scopeHash, "trajectory", hdrTraj)
			} else {
				winner := antigravityrelay.ClaimIDOwner("trajectory", hdrTraj, scopeHash)
				if winner != "" && winner != scopeHash {
					resolvedTraj = antigravityrelay.RemapUUIDForScope(scopeHash, "trajectory", hdrTraj)
				} else {
					resolvedTraj = hdrTraj
				}
			}
		}
		if resolvedTraj != "" && resolvedTraj != hdrTraj {
			header.Set("X-Aicode-Trajectory-Id", resolvedTraj)
		}
	}
	if hdrReq != "" && sourceTraj != "" && resolvedTraj != "" && resolvedTraj != sourceTraj {
		header.Set("X-Aicode-Request-Id", rewriteRelayTrajectoryRequestID(hdrReq, sourceTraj, resolvedTraj))
	}
}

func rewriteRelayTrajectoryRequestID(rawReqID, rawTraj, effTraj string) string {
	if rawReqID == "" || rawTraj == "" || effTraj == "" || rawTraj == effTraj {
		return rawReqID
	}
	if strings.HasPrefix(rawReqID, rawTraj+"-") {
		return effTraj + rawReqID[len(rawTraj):]
	}
	if rawReqID == rawTraj {
		return effTraj
	}
	if strings.Contains(rawReqID, rawTraj) {
		return strings.ReplaceAll(rawReqID, rawTraj, effTraj)
	}
	return effTraj + "-0"
}

func relayContentsHasModelTurn(contents ojson.Result) bool {
	if !contents.IsArray() {
		return false
	}
	found := false
	contents.ForEach(func(_, turn ojson.Result) bool {
		if strings.EqualFold(strings.TrimSpace(turn.Get("role").String()), "model") {
			found = true
			return false
		}
		return true
	})
	return found
}

func antigravityDocHasAnyThoughtSignature(doc *ojson.Doc) bool {
	if doc == nil {
		return false
	}
	found := false
	checkContent := func(content ojson.Result) bool {
		if !content.IsObject() {
			return true
		}
		content.ForEach(func(key, parts ojson.Result) bool {
			if key.Str != "parts" || !parts.IsArray() {
				return true
			}
			parts.ForEach(func(_, part ojson.Result) bool {
				sigs, hasAnyKey, _ := collectAntigravityPartThoughtSignatures(part)
				if hasAnyKey || len(sigs) > 0 {
					found = true
					return false
				}
				return true
			})
			return !found
		})
		return !found
	}
	checkField := func(key, value ojson.Result) bool {
		switch key.Str {
		case "contents":
			if value.IsArray() {
				value.ForEach(func(_, content ojson.Result) bool { return checkContent(content) })
			}
		case "systemInstruction", "system_instruction":
			return checkContent(value)
		}
		return !found
	}
	doc.Get("@this").ForEach(func(key, value ojson.Result) bool {
		if key.Str == "request" && value.IsObject() {
			value.ForEach(checkField)
			return !found
		}
		return checkField(key, value)
	})
	return found
}

func docTrimmedString(doc *ojson.Doc, path string) string {
	res := doc.Get(path)
	if res.Type != ojson.String {
		return ""
	}
	return strings.Clone(strings.TrimSpace(res.Str))
}

func isolateRelayConversationIDsDoc(ctx context.Context, doc *ojson.Doc, params AntigravityRelayPrepareParams, scope, scopeHash string) (bool, bool, bool, bool) {
	labelsPath := "labels"
	sessionIDPath := "sessionId"
	contentsPath := "contents"
	if doc.Get("request").IsObject() {
		labelsPath = "request.labels"
		sessionIDPath = "request.sessionId"
		contentsPath = "request.contents"
	}

	rawCascade := docTrimmedString(doc, labelsPath+".cascade_id")
	rawRoot := docTrimmedString(doc, labelsPath+".root_cascade_id")
	rawParent := docTrimmedString(doc, labelsPath+".parent_cascade_id")
	rawForkSource := docTrimmedString(doc, labelsPath+".fork_source_cascade_id")
	rawTrajectory := docTrimmedString(doc, labelsPath+".trajectory_id")
	rawLastExec := docTrimmedString(doc, labelsPath+".last_execution_id")
	rawLabelReqID := docTrimmedString(doc, labelsPath+".request_id")
	rawSessionID := docTrimmedString(doc, sessionIDPath)
	rawTopRequestID := docTrimmedString(doc, "requestId")

	var reqIDParts []string
	var reqIDCascade, reqIDTrajectory, reqIDCheckpointUID string
	if rawTopRequestID != "" {
		reqIDParts = strings.Split(rawTopRequestID, "/")
		switch len(reqIDParts) {
		case 5:
			reqIDCascade = strings.TrimSpace(reqIDParts[1])
			reqIDTrajectory = strings.TrimSpace(reqIDParts[3])
		case 2:
			reqIDCheckpointUID = strings.TrimSpace(reqIDParts[1])
		}
	}

	hdrTrajectory := ""
	if params.Header != nil {
		hdrTrajectory = strings.TrimSpace(params.Header.Get("X-Aicode-Trajectory-Id"))
	}

	cascadeKey := rawCascade
	if cascadeKey == "" {
		cascadeKey = reqIDCascade
	}
	trajectoryKey := rawTrajectory
	if trajectoryKey == "" {
		trajectoryKey = reqIDTrajectory
	}
	if trajectoryKey == "" {
		trajectoryKey = hdrTrajectory
	}

	if cascadeKey == "" && rawRoot == "" && rawParent == "" && rawForkSource == "" && trajectoryKey == "" && rawLastExec == "" && rawSessionID == "" && reqIDCheckpointUID == "" {
		isolateRelayAICodeHeaders(params.Header, scopeHash, params.CrossAccount, "", "")
		return false, false, false, false
	}

	signaturesOwnedChecked := false
	signaturesOwned := false
	checkSignaturesOwned := func() bool {
		if !signaturesOwnedChecked {
			signaturesOwned = AntigravityRequestSignaturesOwnedForModel(ctx, doc, scope, params.Model)
			signaturesOwnedChecked = true
		}
		return signaturesOwned
	}

	// A session/fork created from a conversation already owned by this
	// credential arrives on Step 1 with brand-new cascade/trajectory/session
	// IDs alongside the parent's model history and thought signatures. Recognize
	// it as a verified same-account fork instead of classifying its IDs as
	// external, while still failing closed if any signature or label belongs to
	// a different credential.
	sameAccountFork := params.Generate &&
		!params.CrossAccount &&
		rawForkSource != "" &&
		rawForkSource != cascadeKey &&
		antigravityrelay.OwnerForID("cascade", rawForkSource) == scopeHash &&
		checkSignaturesOwned()

	// If a generate request arrives with pre-existing model history (for example
	// a thread resumed after running directly against Google before cutover to
	// the proxy) and none of its primary IDs have recorded provenance yet, mark
	// them as external so no pooled account reuses another account's raw IDs.
	if params.Generate && !sameAccountFork {
		primaryOwned := antigravityrelay.OwnerForID("cascade", cascadeKey) != "" ||
			antigravityrelay.OwnerForID("trajectory", trajectoryKey) != "" ||
			antigravityrelay.OwnerForID("session_id", rawSessionID) != ""
		if !primaryOwned {
			hasPriorHistory := relayContentsHasModelTurn(doc.Get(contentsPath)) ||
				rawLastExec != "" ||
				!checkSignaturesOwned()
			if hasPriorHistory {
				for _, pair := range [][2]string{
					{"cascade", cascadeKey},
					{"cascade", rawRoot},
					{"cascade", rawParent},
					{"cascade", rawForkSource},
					{"trajectory", trajectoryKey},
					{"exec", rawLastExec},
					{"session_id", rawSessionID},
					{"checkpoint", reqIDCheckpointUID},
				} {
					if pair[1] != "" {
						antigravityrelay.ClaimIDOwner(pair[0], pair[1], antigravityrelay.ExternalIDOwnerSentinel)
					}
				}
			}
		}
	}

	hasForeignOwner := false
	ownedBySelf := false
	checkOwner := func(kind, id string, primary bool) {
		if id == "" {
			return
		}
		owner := antigravityrelay.OwnerForID(kind, id)
		if owner == "" {
			return
		}
		if owner != scopeHash {
			hasForeignOwner = true
		} else if primary {
			ownedBySelf = true
		}
	}
	checkOwner("cascade", cascadeKey, true)
	checkOwner("cascade", rawRoot, false)
	checkOwner("cascade", rawParent, false)
	checkOwner("cascade", rawForkSource, false)
	checkOwner("trajectory", trajectoryKey, true)
	checkOwner("exec", rawLastExec, false)
	checkOwner("session_id", rawSessionID, true)
	checkOwner("checkpoint", reqIDCheckpointUID, false)

	idConflict := hasForeignOwner || (params.CrossAccount && !ownedBySelf)

	resolveUUID := func(kind, rawID string, avoid ...string) string {
		if rawID == "" {
			return ""
		}
		owner := antigravityrelay.OwnerForID(kind, rawID)
		if owner != "" && owner != scopeHash {
			return antigravityrelay.RemapUUIDForScope(scopeHash, kind, rawID, avoid...)
		}
		if owner == "" && (idConflict || params.CrossAccount) {
			return antigravityrelay.RemapUUIDForScope(scopeHash, kind, rawID, avoid...)
		}
		winner := antigravityrelay.ClaimIDOwner(kind, rawID, scopeHash)
		if winner != "" && winner != scopeHash {
			return antigravityrelay.RemapUUIDForScope(scopeHash, kind, rawID, avoid...)
		}
		return rawID
	}

	effCascade := resolveUUID("cascade", cascadeKey)
	effRoot := ""
	if rawRoot != "" {
		if rawRoot == cascadeKey && effCascade != "" {
			effRoot = effCascade
		} else {
			effRoot = resolveUUID("cascade", rawRoot, effCascade)
		}
	}
	effParent := ""
	if rawParent != "" {
		switch rawParent {
		case cascadeKey:
			effParent = effCascade
		case rawRoot:
			effParent = effRoot
		default:
			effParent = resolveUUID("cascade", rawParent, effCascade)
		}
	}
	effForkSource := ""
	if rawForkSource != "" {
		switch rawForkSource {
		case cascadeKey:
			effForkSource = effCascade
		case rawRoot:
			effForkSource = effRoot
		case rawParent:
			effForkSource = effParent
		default:
			effForkSource = resolveUUID("cascade", rawForkSource, effCascade)
		}
	}
	effTrajectory := resolveUUID("trajectory", trajectoryKey)
	effLastExec := resolveUUID("exec", rawLastExec)
	effCheckpointUID := resolveUUID("checkpoint", reqIDCheckpointUID)

	mutated := false
	setIfChanged := func(path, rawVal, effVal string) {
		if rawVal != "" && effVal != "" && effVal != rawVal {
			if errSet := doc.Set(path, effVal); errSet == nil {
				mutated = true
			}
		}
	}

	setIfChanged(labelsPath+".cascade_id", rawCascade, effCascade)
	setIfChanged(labelsPath+".root_cascade_id", rawRoot, effRoot)
	setIfChanged(labelsPath+".parent_cascade_id", rawParent, effParent)
	setIfChanged(labelsPath+".fork_source_cascade_id", rawForkSource, effForkSource)
	setIfChanged(labelsPath+".trajectory_id", rawTrajectory, effTrajectory)
	setIfChanged(labelsPath+".last_execution_id", rawLastExec, effLastExec)
	if rawLabelReqID != "" && trajectoryKey != "" && effTrajectory != "" && effTrajectory != trajectoryKey {
		newLabelReqID := rewriteRelayTrajectoryRequestID(rawLabelReqID, trajectoryKey, effTrajectory)
		if newLabelReqID != rawLabelReqID {
			if errSet := doc.Set(labelsPath+".request_id", newLabelReqID); errSet == nil {
				mutated = true
			}
		}
	}

	isolateRelayAICodeHeaders(params.Header, scopeHash, idConflict || params.CrossAccount, trajectoryKey, effTrajectory)

	if rawTopRequestID != "" {
		newTopRequestID := rawTopRequestID
		switch len(reqIDParts) {
		case 5:
			newCID := reqIDCascade
			if reqIDCascade != "" {
				if reqIDCascade == cascadeKey && effCascade != "" {
					newCID = effCascade
				} else {
					newCID = resolveUUID("cascade", reqIDCascade)
				}
			}
			newTID := reqIDTrajectory
			if reqIDTrajectory != "" {
				if reqIDTrajectory == trajectoryKey && effTrajectory != "" {
					newTID = effTrajectory
				} else {
					newTID = resolveUUID("trajectory", reqIDTrajectory)
				}
			}
			if newCID != reqIDCascade || newTID != reqIDTrajectory {
				rebuilt := append([]string(nil), reqIDParts...)
				rebuilt[1] = newCID
				rebuilt[3] = newTID
				newTopRequestID = strings.Join(rebuilt, "/")
			}
		case 2:
			if effCheckpointUID != "" && effCheckpointUID != reqIDCheckpointUID {
				newTopRequestID = reqIDParts[0] + "/" + effCheckpointUID
			}
		default:
			if cascadeKey != "" && effCascade != "" && effCascade != cascadeKey {
				newTopRequestID = strings.ReplaceAll(newTopRequestID, cascadeKey, effCascade)
			}
			if trajectoryKey != "" && effTrajectory != "" && effTrajectory != trajectoryKey {
				newTopRequestID = strings.ReplaceAll(newTopRequestID, trajectoryKey, effTrajectory)
			}
		}
		if newTopRequestID != rawTopRequestID {
			if errSet := doc.Set("requestId", newTopRequestID); errSet == nil {
				mutated = true
			}
		}
	}

	if rawSessionID != "" {
		effSessionID := rawSessionID
		if effCascade != "" && effCascade != cascadeKey {
			effSessionID = HashAntigravitySessionID([]byte(effCascade))
			antigravityrelay.RecordIDRemap(scopeHash, "session_id", rawSessionID, effSessionID)
			antigravityrelay.ClaimIDOwner("session_id", effSessionID, scopeHash)
		} else if effCascade == "" {
			remapSessionID := func() string {
				mapped := antigravityrelay.LookupIDRemap(scopeHash, "session_id", rawSessionID)
				if mapped == "" || mapped == rawSessionID {
					mapped = ScopeAntigravitySessionIDForAuth(scope, rawSessionID)
					antigravityrelay.RecordIDRemap(scopeHash, "session_id", rawSessionID, mapped)
				}
				antigravityrelay.ClaimIDOwner("session_id", mapped, scopeHash)
				return mapped
			}
			owner := antigravityrelay.OwnerForID("session_id", rawSessionID)
			if (owner != "" && owner != scopeHash) || (owner == "" && (idConflict || params.CrossAccount)) {
				effSessionID = remapSessionID()
			} else {
				winner := antigravityrelay.ClaimIDOwner("session_id", rawSessionID, scopeHash)
				if winner != "" && winner != scopeHash {
					effSessionID = remapSessionID()
				}
			}
		} else {
			antigravityrelay.ClaimIDOwner("session_id", rawSessionID, scopeHash)
		}
		if effSessionID != "" && effSessionID != rawSessionID {
			if errSet := doc.Set(sessionIDPath, effSessionID); errSet == nil {
				mutated = true
			}
		}
	}

	return mutated, idConflict, signaturesOwnedChecked, signaturesOwned
}
