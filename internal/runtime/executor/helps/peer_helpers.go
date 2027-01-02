package helps

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// PeerStreamFraming describes how PeerExecutor should emit SSE bytes to CLIProxyAPI handlers.
type PeerStreamFraming int

const (
	// PeerStreamRawBytes forwards raw bytes directly without SSE framing modifications
	// (used for passthrough protocols such as Antigravity relay, Claude, OpenAI Responses).
	PeerStreamRawBytes PeerStreamFraming = iota
	// PeerStreamRawSSEEvents splits by complete SSE events (preserving event:/data: lines).
	PeerStreamRawSSEEvents
	// PeerStreamStripDataPrefix extracts the JSON payload after "data: " and skips [DONE]
	// (used by handlers that re-wrap each emitted chunk in "data: <chunk>\n\n", such as OpenAI chat and Gemini default SSE).
	PeerStreamStripDataPrefix
)

// PeerTargetRequest describes the computed outbound HTTP request to a peer proxy.
type PeerTargetRequest struct {
	Method      string
	URL         string
	Body        []byte
	ContentType string
}

// BuildPeerTargetRequest maps an incoming CLIProxyAPI execution request onto the matching
// standard HTTP endpoint of a remote CLIProxyAPI peer, preserving the client wire format
// without double translation.
func BuildPeerTargetRequest(baseURL string, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, isCountTokens bool) PeerTargetRequest {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")

	if pt := opts.Passthrough; pt != nil {
		method := strings.TrimSpace(pt.Method)
		if method == "" {
			method = http.MethodPost
		}
		path := requestPathFromMetadata(opts.Metadata)
		if !isAntigravityPassthroughPath(path) {
			path = buildAntigravityPassthroughPath(pt.API, pt.Call)
		}
		targetURL := base + path
		if q := strings.TrimSpace(pt.RawQuery); q != "" {
			targetURL += "?" + q
		}
		ct := ""
		if pt.Header != nil {
			ct = pt.Header.Get("Content-Type")
		}
		if ct == "" && len(pt.Body) > 0 {
			ct = "application/json"
		}
		return PeerTargetRequest{
			Method:      method,
			URL:         targetURL,
			Body:        bytes.Clone(pt.Body),
			ContentType: ct,
		}
	}

	body := opts.OriginalRequest
	if len(body) == 0 {
		body = req.Payload
	}
	body = rewritePeerModelIfNeeded(body, req.Model)

	reqPath := requestPathFromMetadata(opts.Metadata)
	format := opts.SourceFormat
	if format == "" {
		format = req.Format
	}

	var path string
	query := cloneForwardQuery(opts.Query)

	switch format {
	case sdktranslator.FormatClaude:
		if isCountTokens {
			path = "/v1/messages/count_tokens"
		} else {
			path = "/v1/messages"
		}
	case sdktranslator.FormatOpenAIResponse, sdktranslator.FormatCodex:
		if strings.HasSuffix(reqPath, "/compact") {
			path = "/v1/responses/compact"
		} else {
			path = "/v1/responses"
		}
	case sdktranslator.FormatOpenAI:
		if strings.HasPrefix(reqPath, "/v1/completions") {
			path = "/v1/completions"
		} else {
			path = "/v1/chat/completions"
		}
	case sdktranslator.FormatGemini, sdktranslator.FromString("gemini-cli"):
		modelEsc := url.PathEscape(strings.TrimSpace(req.Model))
		switch {
		case isCountTokens:
			path = "/v1beta/models/" + modelEsc + ":countTokens"
		case opts.Stream:
			path = "/v1beta/models/" + modelEsc + ":streamGenerateContent"
			if strings.TrimSpace(opts.Alt) != "" {
				query.Set("alt", strings.TrimSpace(opts.Alt))
			} else if query.Get("alt") == "" {
				query.Set("alt", "sse")
			}
		default:
			path = "/v1beta/models/" + modelEsc + ":generateContent"
		}
	case sdktranslator.FormatInteractions:
		path = "/v1beta/interactions"
	default:
		if strings.HasPrefix(reqPath, "/v1/") || strings.HasPrefix(reqPath, "/v1beta/") {
			path = reqPath
		} else {
			path = "/v1/chat/completions"
		}
	}

	targetURL := base + path
	if encoded := query.Encode(); encoded != "" {
		targetURL += "?" + encoded
	}

	ct := "application/json"
	if opts.Headers != nil {
		if hct := strings.TrimSpace(opts.Headers.Get("Content-Type")); hct != "" {
			ct = hct
		}
	}

	return PeerTargetRequest{
		Method:      http.MethodPost,
		URL:         targetURL,
		Body:        body,
		ContentType: ct,
	}
}

// DeterminePeerStreamFraming returns the chunk framing strategy expected by the local
// HTTP handler for this request's format.
func DeterminePeerStreamFraming(req cliproxyexecutor.Request, opts cliproxyexecutor.Options) PeerStreamFraming {
	if opts.Passthrough != nil {
		return PeerStreamRawBytes
	}
	format := opts.SourceFormat
	if format == "" {
		format = req.Format
	}
	switch format {
	case sdktranslator.FormatOpenAI:
		return PeerStreamStripDataPrefix
	case sdktranslator.FormatGemini, sdktranslator.FromString("gemini-cli"):
		if strings.TrimSpace(opts.Alt) == "" {
			return PeerStreamStripDataPrefix
		}
		return PeerStreamRawBytes
	case sdktranslator.FormatInteractions:
		return PeerStreamRawSSEEvents
	default:
		// Claude, OpenAI Responses, Codex, Antigravity expect raw SSE bytes verbatim.
		return PeerStreamRawBytes
	}
}

// CopyPeerForwardHeaders copies safe client request headers onto the outbound peer request.
// Hop-by-hop headers, client auth headers, and incoming peer-coordination headers are stripped.
func CopyPeerForwardHeaders(dst, src http.Header) {
	if dst == nil || src == nil {
		return
	}
	for k, vals := range src {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		switch lk {
		case "authorization", "x-api-key", "x-goog-api-key", "api-key",
			"host", "content-length", "connection", "keep-alive",
			"proxy-authenticate", "proxy-authorization", "te", "trailer",
			"transfer-encoding", "upgrade", "accept-encoding":
			continue
		}
		if strings.HasPrefix(lk, "x-cpa-peer-") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// StripPeerResponseHeaders returns a cloned header map without internal X-CPA-Peer-*
// coordination headers or hop-by-hop headers.
func StripPeerResponseHeaders(src http.Header) http.Header {
	if src == nil {
		return nil
	}
	out := make(http.Header, len(src))
	for k, vals := range src {
		lk := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(lk, "x-cpa-peer-") {
			continue
		}
		switch lk {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
			"te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[k] = copied
	}
	return out
}

// ParseRetryAfterHeader parses an HTTP Retry-After header (delta-seconds or HTTP-date).
func ParseRetryAfterHeader(h http.Header, now time.Time) *time.Duration {
	if h == nil {
		return nil
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return nil
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return nil
		}
		d := time.Duration(secs) * time.Second
		return &d
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d > 0 {
			return &d
		}
	}
	return nil
}

// StreamPeerBody reads an HTTP streaming response body and invokes emit according to framing.
// It uses bufio.Reader so arbitrarily large SSE payloads never fail on token size limits.
func StreamPeerBody(ctx context.Context, body io.Reader, framing PeerStreamFraming, emit func([]byte) bool) error {
	switch framing {
	case PeerStreamRawBytes:
		buf := make([]byte, 32<<10)
		for {
			n, errRead := body.Read(buf)
			if n > 0 {
				if !emit(bytes.Clone(buf[:n])) {
					return nil
				}
			}
			if errRead != nil {
				if errors.Is(errRead, io.EOF) {
					return nil
				}
				return errRead
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}

	case PeerStreamRawSSEEvents:
		reader := bufio.NewReaderSize(body, 32<<10)
		var eventBuf bytes.Buffer
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			line, errRead := reader.ReadBytes('\n')
			if len(line) > 0 {
				trimmed := bytes.TrimRight(line, "\r\n")
				if len(trimmed) == 0 {
					if eventBuf.Len() > 0 {
						eventBuf.WriteString("\n")
						if !emit(bytes.Clone(eventBuf.Bytes())) {
							return nil
						}
						eventBuf.Reset()
					}
				} else if !bytes.HasPrefix(trimmed, []byte(":")) {
					eventBuf.Write(trimmed)
					eventBuf.WriteByte('\n')
				}
			}
			if errRead != nil {
				if errors.Is(errRead, io.EOF) {
					if eventBuf.Len() > 0 {
						eventBuf.WriteByte('\n')
						_ = emit(bytes.Clone(eventBuf.Bytes()))
					}
					return nil
				}
				return errRead
			}
		}

	case PeerStreamStripDataPrefix:
		reader := bufio.NewReaderSize(body, 32<<10)
		var dataLines [][]byte
		flush := func() bool {
			if len(dataLines) == 0 {
				return true
			}
			payload := bytes.Join(dataLines, []byte("\n"))
			dataLines = dataLines[:0]
			trimmed := bytes.TrimSpace(payload)
			if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) {
				return true
			}
			return emit(bytes.Clone(trimmed))
		}
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			line, errRead := reader.ReadBytes('\n')
			if len(line) > 0 {
				trimmed := bytes.TrimRight(line, "\r\n")
				if len(trimmed) == 0 {
					if !flush() {
						return nil
					}
				} else if bytes.HasPrefix(trimmed, []byte("data:")) {
					val := trimmed[len("data:"):]
					if len(val) > 0 && val[0] == ' ' {
						val = val[1:]
					}
					dataLines = append(dataLines, bytes.Clone(val))
				}
			}
			if errRead != nil {
				if errors.Is(errRead, io.EOF) {
					_ = flush()
					return nil
				}
				return errRead
			}
		}
	}
	return nil
}

func requestPathFromMetadata(meta map[string]any) string {
	if meta == nil {
		return ""
	}
	raw, _ := meta[cliproxyexecutor.RequestPathMetadataKey].(string)
	return strings.TrimSpace(raw)
}

func isAntigravityPassthroughPath(path string) bool {
	return strings.HasPrefix(path, "/agy/") ||
		strings.HasPrefix(path, "/v1internal:") ||
		strings.HasPrefix(path, "/v1alpha:") ||
		path == "/oauth2/v2/userinfo"
}

func buildAntigravityPassthroughPath(api, call string) string {
	switch strings.TrimSpace(api) {
	case "oauth2", "userinfo":
		return "/oauth2/v2/userinfo"
	case "v1alpha":
		return "/v1alpha:" + strings.TrimSpace(call)
	default:
		return "/v1internal:" + strings.TrimSpace(call)
	}
}

func cloneForwardQuery(src url.Values) url.Values {
	out := make(url.Values)
	for k, vals := range src {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "key" || lk == "api_key" {
			continue
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[k] = copied
	}
	return out
}

func rewritePeerModelIfNeeded(body []byte, targetModel string) []byte {
	targetModel = strings.TrimSpace(targetModel)
	if len(body) == 0 || targetModel == "" {
		return body
	}
	doc := ojson.NewDoc(body)
	if doc == nil {
		return body
	}
	existing := doc.Get("model")
	if !existing.Exists() {
		return body
	}
	if strings.TrimSpace(existing.String()) == targetModel {
		return body
	}
	if errSet := doc.Set("model", targetModel); errSet != nil {
		return body
	}
	return doc.Bytes()
}
