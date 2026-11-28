package riskguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// MetadataFirstSeenAt is the credential metadata key holding the time the
// credential was first seen (RFC 3339 string or Unix seconds/milliseconds).
const MetadataFirstSeenAt = "first_seen_at"

// directNetworkIdentity names traffic that leaves without a proxy.
const directNetworkIdentity = "direct"

// hashIdentity returns a 16-hex-digit, domain-separated SHA-256 prefix. The
// domain keeps equal inputs from different identity kinds unlinkable.
func hashIdentity(domain, value string) string {
	sum := sha256.Sum256([]byte("cpa-risk/" + domain + "\x00" + value))
	return hex.EncodeToString(sum[:8])
}

// CredentialHash returns a stable hash of a credential ID. It returns "" for
// an empty ID.
func CredentialHash(authID string) string {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return ""
	}
	return hashIdentity("credential", authID)
}

// NetworkIdentity normalizes a proxy URL to the identity that upstream sees:
// scheme, user name and host. The password never takes part. An empty or
// "direct" proxy maps to the shared direct identity.
func NetworkIdentity(proxyURL string) string {
	raw := strings.TrimSpace(proxyURL)
	switch strings.ToLower(raw) {
	case "", "direct", "none":
		return directNetworkIdentity
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		// Unparseable values still identify a distinct route. Only the hash of
		// this value leaves the package.
		return "opaque:" + raw
	}
	identity := strings.ToLower(parsed.Scheme) + "://"
	if parsed.User != nil && parsed.User.Username() != "" {
		identity += parsed.User.Username() + "@"
	}
	return identity + strings.ToLower(parsed.Host)
}

// NetworkHash returns the hash of NetworkIdentity(proxyURL).
func NetworkHash(proxyURL string) string {
	return hashIdentity("network", NetworkIdentity(proxyURL))
}

// ClientClass reduces a User-Agent to "product/major.minor", dropping
// platform details, build numbers and free text. Browsers map to "browser".
func ClientClass(userAgent string) string {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		return "unknown"
	}
	token := ua
	if idx := strings.IndexAny(token, " ("); idx >= 0 {
		token = token[:idx]
	}
	name, version, _ := strings.Cut(token, "/")
	name = sanitizeClientName(name)
	if name == "" {
		return "other"
	}
	if name == "mozilla" {
		return "browser"
	}
	if version = majorMinor(version); version != "" {
		return name + "/" + version
	}
	return name
}

func sanitizeClientName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if b.Len() >= 32 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func majorMinor(version string) string {
	parts := strings.SplitN(version, ".", 3)
	out := make([]string, 0, 2)
	for _, part := range parts {
		if len(out) == 2 {
			break
		}
		digits := part
		for i, r := range part {
			if r < '0' || r > '9' {
				digits = part[:i]
				break
			}
		}
		if digits == "" {
			break
		}
		out = append(out, digits)
	}
	return strings.Join(out, ".")
}

// PromptHash fingerprints instruction text after case folding and collapsing
// every Unicode space (including NBSP) to one ASCII space. It returns "" for
// blank text. The raw text never leaves the caller.
func PromptHash(text string) string {
	fields := strings.FieldsFunc(strings.ToLower(text), unicode.IsSpace)
	if len(fields) == 0 {
		return ""
	}
	return hashIdentity("prompt", strings.Join(fields, " "))
}

// FirstSeen reads MetadataFirstSeenAt from credential metadata.
func FirstSeen(metadata map[string]any) (time.Time, bool) {
	if metadata == nil {
		return time.Time{}, false
	}
	switch v := metadata[MetadataFirstSeenAt].(type) {
	case string:
		raw := strings.TrimSpace(v)
		if raw == "" {
			return time.Time{}, false
		}
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			return ts, true
		}
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return unixAuto(n), true
		}
	case float64:
		return unixAuto(int64(v)), v > 0
	case int64:
		return unixAuto(v), v > 0
	case int:
		return unixAuto(int64(v)), v > 0
	}
	return time.Time{}, false
}

// unixAuto treats values above 1e11 as milliseconds.
func unixAuto(n int64) time.Time {
	if n > 100_000_000_000 {
		return time.UnixMilli(n)
	}
	return time.Unix(n, 0)
}
