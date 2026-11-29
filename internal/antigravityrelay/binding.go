package antigravityrelay

import (
	"context"
	"slices"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

// One Antigravity CLI instance must stay on one account: loadCodeAssist
// returns a per-account project that the CLI sends back on later calls. When
// several credentials could serve and none is configured, each client key is
// bound to one credential, and the binding is kept (in the KV store when one
// is enabled, so it survives restarts).

var (
	bindMu   sync.Mutex
	bindings = map[string]string{} // hashed client key -> auth ID
	bindRead = map[string]bool{}   // hashed client key -> persisted binding read
)

const bindingKVPrefix = "cpa:antigravity-relay:binding:"

// Bound returns the credential clientKey is bound to, or "" when it has no
// binding yet. It does not create one.
func Bound(clientKey string) string {
	key := kvstore.HashKeyPart(clientKey)
	bindMu.Lock()
	defer bindMu.Unlock()
	return boundLocked(key)
}

func boundLocked(key string) string {
	if !bindRead[key] {
		bindRead[key] = true
		var persisted string
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), bindingKVPrefix+key, &persisted); found && persisted != "" {
			bindings[key] = persisted
		}
	}
	return bindings[key]
}

// Bind returns the credential bound to clientKey. A binding to a credential
// that is no longer among candidates is replaced by the candidate with the
// fewest bound clients.
func Bind(clientKey string, candidates []string) string {
	if len(candidates) == 0 {
		return ""
	}
	key := kvstore.HashKeyPart(clientKey)
	bindMu.Lock()
	defer bindMu.Unlock()
	if bound := boundLocked(key); bound != "" && slices.Contains(candidates, bound) {
		return bound
	}
	load := make(map[string]int, len(candidates))
	for _, authID := range bindings {
		load[authID]++
	}
	sorted := slices.Clone(candidates)
	slices.Sort(sorted)
	chosen := sorted[0]
	for _, authID := range sorted[1:] {
		if load[authID] < load[chosen] {
			chosen = authID
		}
	}
	bindings[key] = chosen
	kvstore.KVSetJSONBestEffort(context.Background(), bindingKVPrefix+key, chosen, 0)
	return chosen
}

// ResetBindingsForTest drops every binding from memory.
func ResetBindingsForTest() {
	bindMu.Lock()
	bindings = map[string]string{}
	bindRead = map[string]bool{}
	bindMu.Unlock()
}
