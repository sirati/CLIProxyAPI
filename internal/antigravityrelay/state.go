// Package antigravityrelay holds the relay-specific parts of the Antigravity
// CLI relay: whether it is on, which client versions it accepts, how it
// filters agy's headers, and the quota and project it reads from the answers
// it passes through.
//
// The relay itself is not here: a relayed call runs through the auth manager
// like any other request (sdk/cliproxy/auth, Options.Passthrough), and the
// Antigravity executor forwards it with the selected credential. Other packages
// consult Enabled and BlocksOtherClients to keep the proxy's own Antigravity
// calls and other clients away from the credentials while the relay is on.
package antigravityrelay

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// Settings is the runtime relay configuration other packages consult.
type Settings struct {
	Enabled                 bool
	BlockOtherClients       bool
	SupportedClientVersions []string
	SwitchoverCooldown      time.Duration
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
// Antigravity calls of its own (model probes, project and credits lookups,
// proactive token refresh, Hub version lookups).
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

// SwitchoverCooldown returns the configured wait before moving a bound relay
// session from a quota-exhausted credential to another credential.
func SwitchoverCooldown() time.Duration {
	s := current.Load()
	if s == nil || !s.Enabled || s.SwitchoverCooldown <= 0 {
		return 0
	}
	return s.SwitchoverCooldown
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
// CLI is told. Non-relay requests that would need an Antigravity credential
// while block-other-clients is on get the same message.
func RejectMessage(versions []string) string {
	return "Make sure you use the official Antigravity client, latest supported version " + NewestVersion(versions) + "."
}

// CurrentRejectMessage is RejectMessage for the configured versions.
func CurrentRejectMessage() string {
	versions := Current().SupportedClientVersions
	if len(versions) == 0 {
		versions = config.DefaultAntigravityRelayClientVersions
	}
	return RejectMessage(versions)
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

// The upstream APIs a relayed call goes to (PassthroughRequest.API).
const (
	// APICloudCode is Cloud Code v1internal, behind relay.upstream-url.
	APICloudCode = "v1internal"
	// APIAICode is aicode v1alpha, behind relay.aicode-url.
	APIAICode = "v1alpha"
	// APIUserinfo is Google's userinfo endpoint, behind relay.userinfo-url.
	APIUserinfo = "userinfo"
)

// GenerateMethod reports whether a Cloud Code or aicode method generates
// content, so its answer carries token usage.
func GenerateMethod(method string) bool {
	return method == "generateContent" || method == "streamGenerateContent"
}

// SessionPrefix starts the session identity of every relayed call:
// "agy-relay:<scope>:<instance>", where the scope is a hash of the relay
// token (or client key) and the instance comes from the /agy/<instance>/ URL.
// The relay sends it as the request's X-Session-Id, so the session-affinity
// cache keeps it as SessionCachePrefix + "<scope>:<instance>".
const (
	SessionPrefix      = "agy-relay:"
	SessionCachePrefix = "header:" + SessionPrefix
)

// SessionKey is the session identity of an agy instance under scope.
func SessionKey(scope, instance string) string {
	return SessionPrefix + scope + ":" + instance
}

// SessionInstance returns the instance of a session-affinity identity the
// relay created, or false for any other identity.
func SessionInstance(sessionID string) (string, bool) {
	rest, found := strings.CutPrefix(sessionID, SessionCachePrefix)
	if !found {
		return "", false
	}
	_, instance, found := strings.Cut(rest, ":")
	return instance, found
}
