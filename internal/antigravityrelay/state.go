// Package antigravityrelay holds the shared state of the Antigravity CLI relay:
// whether it is on, which client versions it accepts, and the quota it reads
// from the responses it relays.
//
// While the relay is on, the official Antigravity CLI (agy) is the only client
// that may use Antigravity credentials, and the proxy makes no Cloud Code
// calls of its own with them. Other packages consult Enabled and
// BlocksOtherClients to gate those paths.
package antigravityrelay

import (
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/MoeForge/moego/json"
)

// Settings is the runtime relay configuration other packages consult.
type Settings struct {
	Enabled                 bool
	BlockOtherClients       bool
	SupportedClientVersions []string
}

var current atomic.Pointer[Settings]

// Configure replaces the runtime relay settings.
func Configure(settings Settings) {
	settings.SupportedClientVersions = append([]string(nil), settings.SupportedClientVersions...)
	current.Store(&settings)
}

// Current returns the runtime relay settings.
func Current() Settings {
	if s := current.Load(); s != nil {
		return *s
	}
	return Settings{}
}

// Enabled reports whether the relay is on. While it is, the proxy makes no
// Cloud Code calls of its own with Antigravity credentials.
func Enabled() bool {
	s := current.Load()
	return s != nil && s.Enabled
}

// BlocksOtherClients reports whether non-relay requests must not use
// Antigravity credentials.
func BlocksOtherClients() bool {
	s := current.Load()
	return s != nil && s.Enabled && s.BlockOtherClients
}

const clientPrefix = "antigravity/cli/"

// ClientVersion extracts <version> from an "antigravity/cli/<version> (...)"
// user agent.
func ClientVersion(userAgent string) (string, bool) {
	userAgent = strings.TrimSpace(userAgent)
	if !strings.HasPrefix(userAgent, clientPrefix) {
		return "", false
	}
	rest := userAgent[len(clientPrefix):]
	if end := strings.IndexAny(rest, " ("); end >= 0 {
		rest = rest[:end]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

// ClientAllowed reports whether userAgent is an official Antigravity CLI of a
// supported version.
func ClientAllowed(userAgent string, versions []string) bool {
	version, ok := ClientVersion(userAgent)
	if !ok {
		return false
	}
	for _, supported := range versions {
		if strings.TrimSpace(supported) == version {
			return true
		}
	}
	return false
}

// NewestVersion returns the highest of versions, comparing dotted numbers.
func NewestVersion(versions []string) string {
	best := ""
	for _, version := range versions {
		version = strings.TrimSpace(version)
		if version == "" {
			continue
		}
		if best == "" || compareVersions(version, best) > 0 {
			best = version
		}
	}
	return best
}

func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return strings.Compare(a, b)
}

// RejectMessage is what a client that is not a supported official Antigravity
// CLI is told.
func RejectMessage(versions []string) string {
	return "Make sure you use the official Antigravity client, latest supported version " + NewestVersion(versions) + "."
}

// ErrorBody renders a Google-style error body.
func ErrorBody(code int, status, message string) []byte {
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"status":  status,
		},
	})
	return body
}

// RejectBody is the 403 body for a client that is not a supported official
// Antigravity CLI.
func RejectBody(versions []string) []byte {
	return ErrorBody(403, "PERMISSION_DENIED", RejectMessage(versions))
}
