package helps

import (
	"context"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// AntigravityMaxTPURetriesFor is the same-credential micro-retry budget of a
// request before its first byte: none for a probe of a closed outage gate,
// which retries the probe itself, and AntigravityMaxTPURetries otherwise.
func AntigravityMaxTPURetriesFor(ctx context.Context) int {
	if cliproxyauth.IsOutageProbe(ctx) {
		return 0
	}
	return AntigravityMaxTPURetries
}
