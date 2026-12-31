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

func TestHandoffAffinityPreservesTimestampsAndImportsLegacyZeroCreatedAt(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	const ttl = 45 * time.Minute

	srcSelector := &SessionAffinitySelector{
		cache: newSessionCacheWithOptions(ttl, defaultMaxSessionEntries, func() time.Time { return now }),
	}
	defer srcSelector.cache.Stop()
	src := NewManager(nil, srcSelector, nil)

	tCreated := now.Add(-30 * time.Minute)
	tLastGen := now.Add(-10 * time.Minute)
	tExpires := now.Add(35 * time.Minute)

	srcCache := src.sessionAffinityCache()
	srcCache.mu.Lock()
	srcCache.ensureInitializedLocked()
	srcCache.replaceAliasGroupsWithTimestampsLocked(
		"auth-a", tExpires, tCreated, tLastGen,
		[]string{"alias-gen-1", "alias-gen-2"},
		sessionBinding{sessionID: "session-gen", provider: "antigravity", sequence: 11},
		false,
	)
	srcCache.replaceAliasGroupsWithTimestampsLocked(
		"auth-b", tExpires, tCreated, time.Time{},
		[]string{"alias-ctrl-1"},
		sessionBinding{sessionID: "session-ctrl", provider: "antigravity", sequence: 12},
		false,
	)
	srcCache.mu.Unlock()

	groups := src.ExportHandoffAffinity()
	if len(groups) != 2 {
		t.Fatalf("exported %d groups, want 2", len(groups))
	}
	if !groups[0].CreatedAt.Equal(tCreated) || !groups[0].LastGenerateAt.Equal(tLastGen) {
		t.Fatalf("exported group[0] timestamps = (created=%v, lastGen=%v), want (%v, %v)", groups[0].CreatedAt, groups[0].LastGenerateAt, tCreated, tLastGen)
	}
	if !groups[1].CreatedAt.Equal(tCreated) || !groups[1].LastGenerateAt.IsZero() {
		t.Fatalf("exported group[1] timestamps = (created=%v, lastGen=%v), want (%v, zero)", groups[1].CreatedAt, groups[1].LastGenerateAt, tCreated)
	}

	// Add a legacy handoff group with zero CreatedAt and zero LastGenerateAt.
	legacyExpires := now.Add(20 * time.Minute)
	groups = append(groups, HandoffAffinityGroup{
		AuthID:          "auth-legacy",
		Aliases:         []string{"alias-legacy-1"},
		ExpiresAt:       legacyExpires,
		BindingSession:  "session-legacy",
		BindingProvider: "antigravity",
		BindingSequence: 13,
	})

	dstSelector := &SessionAffinitySelector{
		cache: newSessionCacheWithOptions(ttl, defaultMaxSessionEntries, func() time.Time { return now }),
	}
	defer dstSelector.cache.Stop()
	dst := NewManager(nil, dstSelector, nil)
	dst.ImportHandoffAffinity(groups)

	dstCache := dst.sessionAffinityCache()

	genRes := dstCache.peekWithBindingProviderTimestamps("alias-gen-1")
	if !genRes.ok || genRes.authID != "auth-a" || !genRes.createdAt.Equal(tCreated) || !genRes.lastGenerateAt.Equal(tLastGen) {
		t.Fatalf("imported generate binding = %+v, want auth-a createdAt=%v lastGenerateAt=%v", genRes, tCreated, tLastGen)
	}

	ctrlRes := dstCache.peekWithBindingProviderTimestamps("alias-ctrl-1")
	if !ctrlRes.ok || ctrlRes.authID != "auth-b" || !ctrlRes.createdAt.Equal(tCreated) || !ctrlRes.lastGenerateAt.IsZero() {
		t.Fatalf("imported control-plane binding = %+v, want auth-b createdAt=%v lastGenerateAt=zero", ctrlRes, tCreated)
	}

	legacyRes := dstCache.peekWithBindingProviderTimestamps("alias-legacy-1")
	wantLegacyCreated := legacyExpires.Add(-ttl)
	if !legacyRes.ok || legacyRes.authID != "auth-legacy" || !legacyRes.createdAt.Equal(wantLegacyCreated) || !legacyRes.lastGenerateAt.IsZero() {
		t.Fatalf("imported legacy binding = %+v, want auth-legacy createdAt=%v lastGenerateAt=zero", legacyRes, wantLegacyCreated)
	}
}
