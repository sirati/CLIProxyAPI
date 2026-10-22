package auth

import (
	"slices"
	"testing"
	"time"
)

// TestHandoffAffinityKeepsCrossAccountBindings moves a session binding to a
// new process and checks that its alias session IDs and its cross-account
// flag survive.
func TestHandoffAffinityKeepsCrossAccountBindings(t *testing.T) {
	src := NewManager(nil, NewSessionAffinitySelector(nil), nil)
	cache := src.sessionAffinityCache()
	if cache == nil {
		t.Fatal("source manager has no session affinity cache")
	}
	binding := sessionBinding{sessionID: "session-1", aliasSessionIDs: []string{"session-2"}, provider: "antigravity", sequence: 7}
	cache.mu.Lock()
	cache.ensureInitializedLocked()
	cache.replaceAliasGroupsLocked("auth-a", time.Now().Add(time.Hour), []string{"alias-1", "alias-2"}, binding, true)
	cache.mu.Unlock()

	groups := src.ExportHandoffAffinity()
	if len(groups) != 1 {
		t.Fatalf("exported %d groups, want 1", len(groups))
	}
	dst := NewManager(nil, NewSessionAffinitySelector(nil), nil)
	dst.ImportHandoffAffinity(groups)

	dstCache := dst.sessionAffinityCache()
	dstCache.mu.RLock()
	got, ok := dstCache.groups["alias-1"]
	dstCache.mu.RUnlock()
	if !ok {
		t.Fatal("imported binding missing")
	}
	if got.authID != "auth-a" || !got.crossAccount || got.binding.sessionID != "session-1" || got.binding.sequence != 7 ||
		!slices.Equal(got.binding.aliasSessionIDs, []string{"session-2"}) {
		t.Fatalf("imported binding = %+v, want auth-a, cross-account, session-1 with alias session-2", got)
	}
}
