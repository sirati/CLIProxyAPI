package antigravityrelay

import (
	"net/http"
	"net/url"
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
	// The proxy's client key check also reads these; a key sent there must
	// never reach Google.
	"X-Goog-Api-Key": true,
	"X-Api-Key":      true,
	"Cookie":         true,
	// Client-to-proxy account preference and provider isolation headers; never forward to Google.
	"X-Cliproxy-Pin-Account":       true,
	"X-Cliproxy-Preferred-Account": true,
	"X-Cliproxy-Parent-Session-Id": true,
	"X-Cliproxy-Provider":          true,
}

// credentialQueryParams are query parameters that may carry a client key
// for the proxy's own key check.
var credentialQueryParams = map[string]bool{
	"key":          true,
	"api_key":      true,
	"access_token": true,
	"auth_token":   true,
}

// ForwardQuery returns rawQuery without parameters that may carry a client
// key, keeping every other parameter as sent and in order.
func ForwardQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	kept := make([]string, 0, strings.Count(rawQuery, "&")+1)
	for _, pair := range strings.Split(rawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if decoded, errUnescape := url.QueryUnescape(name); errUnescape == nil {
			name = decoded
		}
		if credentialQueryParams[strings.ToLower(name)] {
			continue
		}
		kept = append(kept, pair)
	}
	return strings.Join(kept, "&")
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
		if hopByHopHeaders[canonical] || tokens[canonical] || canonical == "X-Cliproxy-Auth-Id" {
			continue
		}
		dst[canonical] = append([]string(nil), values...)
	}
}
