package antigravityrelay

import (
	"net/http"
	"strings"
)

// hopByHopHeaders apply to one connection only and are never forwarded.
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Proxy-Connection":    true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// relayRequestOnlyDropped are request headers that are not the Antigravity
// CLI's own: Host and Content-Length belong to the new request, and the rest
// is what a reverse proxy in front of this one adds.
var relayRequestOnlyDropped = map[string]bool{
	"Host":           true,
	"Content-Length": true,
	"Authorization":  true,
	"Forwarded":      true,
	"Via":            true,
	"X-Real-Ip":      true,
}

func connectionTokens(header http.Header) map[string]bool {
	tokens := map[string]bool{}
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				tokens[http.CanonicalHeaderKey(token)] = true
			}
		}
	}
	return tokens
}

// CopyRequestHeaders copies the Antigravity CLI's headers to an upstream
// request. It leaves out hop-by-hop and reverse-proxy headers and
// Authorization, which the caller sets to the real access token.
func CopyRequestHeaders(dst, src http.Header) {
	tokens := connectionTokens(src)
	for name, values := range src {
		canonical := http.CanonicalHeaderKey(name)
		if hopByHopHeaders[canonical] || tokens[canonical] || relayRequestOnlyDropped[canonical] || strings.HasPrefix(canonical, "X-Forwarded-") {
			continue
		}
		dst[canonical] = append([]string(nil), values...)
	}
}

// CopyResponseHeaders copies upstream response headers for the client,
// leaving out hop-by-hop headers.
func CopyResponseHeaders(dst, src http.Header) {
	tokens := connectionTokens(src)
	for name, values := range src {
		canonical := http.CanonicalHeaderKey(name)
		if hopByHopHeaders[canonical] || tokens[canonical] {
			continue
		}
		dst[canonical] = append([]string(nil), values...)
	}
}
