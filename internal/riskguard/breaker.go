package riskguard

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	log "github.com/sirupsen/logrus"
)

const (
	defaultBreakerQuarantine = 30 * time.Minute
	defaultBreakerThreshold  = 3
	defaultBreakerWindow     = 10 * time.Minute

	breakerKVPrefix   = "cpa:riskguard:quarantine:"
	breakerKVIndexKey = "cpa:riskguard:quarantine:index"
)

// BreakerSettings is the parsed network breaker configuration.
type BreakerSettings struct {
	Enabled    bool
	Quarantine time.Duration
	Threshold  int
	Window     time.Duration
}

// BreakerSettingsFromConfig parses the breaker configuration with defaults.
func BreakerSettingsFromConfig(c config.AntigravityNetworkBreakerConfig) BreakerSettings {
	s := BreakerSettings{
		Enabled:    c.Enabled,
		Quarantine: defaultBreakerQuarantine,
		Threshold:  defaultBreakerThreshold,
		Window:     defaultBreakerWindow,
	}
	if d, ok := parsePositiveDuration(c.Quarantine); ok {
		s.Quarantine = d
	}
	if c.Fingerprint429Threshold > 0 {
		s.Threshold = c.Fingerprint429Threshold
	}
	if d, ok := parsePositiveDuration(c.Window); ok {
		s.Window = d
	}
	return s
}

// Quarantine describes an open breaker for one network identity hash.
type Quarantine struct {
	NetworkHash    string    `json:"network_hash"`
	Until          time.Time `json:"until"`
	Reason         string    `json:"reason"`
	CredentialHash string    `json:"trigger_credential_hash,omitempty"`
}

// Breaker quarantines network identities after terminal or repeated
// fingerprint-like failures.
type Breaker struct {
	mu           sync.Mutex
	persist      bool
	quarantined  map[string]Quarantine
	fingerprints map[string][]time.Time
	loaded       map[string]bool
	indexLoaded  bool
}

var defaultBreaker = &Breaker{persist: true}

// DefaultBreaker returns the process-wide network breaker.
func DefaultBreaker() *Breaker { return defaultBreaker }

func (b *Breaker) reset() {
	b.mu.Lock()
	b.quarantined = nil
	b.fingerprints = nil
	b.loaded = nil
	b.indexLoaded = false
	b.mu.Unlock()
}

func breakerKVKey(networkHash string) string { return breakerKVPrefix + networkHash }

func (b *Breaker) persistQuarantineLocked(q Quarantine, ttl time.Duration) {
	if !b.persist || q.NetworkHash == "" {
		return
	}
	if _, ok := kvstore.LocalKVClient(); !ok {
		return
	}
	if ttl <= 0 {
		ttl = time.Until(q.Until)
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	ctx := context.Background()
	if !kvstore.KVSetJSONBestEffort(ctx, breakerKVKey(q.NetworkHash), q, ttl) {
		return
	}
	var index []string
	_, _ = kvstore.KVGetJSONBestEffort(ctx, breakerKVIndexKey, &index)
	seen := make(map[string]struct{}, len(index)+1)
	updated := make([]string, 0, len(index)+1)
	for _, hash := range index {
		if hash == "" {
			continue
		}
		if _, ok := seen[hash]; !ok {
			seen[hash] = struct{}{}
			updated = append(updated, hash)
		}
	}
	if _, ok := seen[q.NetworkHash]; !ok {
		updated = append(updated, q.NetworkHash)
		kvstore.KVSetJSONBestEffort(ctx, breakerKVIndexKey, updated, 0)
	}
}

func (b *Breaker) loadOneLocked(networkHash string, at time.Time) {
	if !b.persist || networkHash == "" {
		return
	}
	if b.loaded != nil && b.loaded[networkHash] {
		return
	}
	if _, ok := kvstore.LocalKVClient(); !ok {
		return
	}
	var persisted Quarantine
	kvMode, found := kvstore.KVGetJSONBestEffort(context.Background(), breakerKVKey(networkHash), &persisted)
	if !kvMode {
		return
	}
	if b.loaded == nil {
		b.loaded = make(map[string]bool)
	}
	b.loaded[networkHash] = true
	if !found || persisted.NetworkHash == "" {
		return
	}
	if !persisted.Until.After(at) {
		kvstore.KVDelBestEffort(context.Background(), breakerKVKey(networkHash))
		return
	}
	if b.quarantined == nil {
		b.quarantined = make(map[string]Quarantine)
	}
	if existing, ok := b.quarantined[networkHash]; !ok || persisted.Until.After(existing.Until) {
		b.quarantined[networkHash] = persisted
	}
}

func (b *Breaker) loadIndexLocked(at time.Time) {
	if !b.persist || b.indexLoaded {
		return
	}
	if _, ok := kvstore.LocalKVClient(); !ok {
		return
	}
	var index []string
	kvMode, found := kvstore.KVGetJSONBestEffort(context.Background(), breakerKVIndexKey, &index)
	if !kvMode {
		return
	}
	b.indexLoaded = true
	if !found || len(index) == 0 {
		return
	}
	live := make([]string, 0, len(index))
	for _, hash := range index {
		b.loadOneLocked(hash, at)
		if q, ok := b.quarantined[hash]; ok && q.Until.After(at) {
			live = append(live, hash)
		}
	}
	if len(live) != len(index) {
		kvstore.KVSetJSONBestEffort(context.Background(), breakerKVIndexKey, live, 0)
	}
}

// RecordTerminal trips the breaker for networkHash after a terminal account
// error on a credential. It reports whether the breaker tripped.
func (b *Breaker) RecordTerminal(networkHash, credentialHash string, class Class, s BreakerSettings) bool {
	if b == nil || !s.Enabled || networkHash == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tripLocked(networkHash, credentialHash, string(class), s)
}

// RecordFingerprint429 counts a fingerprint-like 429 on networkHash and trips
// the breaker once the count within the window reaches the threshold.
func (b *Breaker) RecordFingerprint429(networkHash, credentialHash string, s BreakerSettings) bool {
	if b == nil || !s.Enabled || networkHash == "" {
		return false
	}
	at := now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fingerprints == nil {
		b.fingerprints = make(map[string][]time.Time)
	}
	events := b.fingerprints[networkHash]
	cutoff := at.Add(-s.Window)
	idx := sort.Search(len(events), func(i int) bool { return events[i].After(cutoff) })
	events = append(events[idx:], at)
	b.fingerprints[networkHash] = events
	if len(events) < s.Threshold {
		return false
	}
	delete(b.fingerprints, networkHash)
	return b.tripLocked(networkHash, credentialHash, string(ClassFingerprint)+"_repeated", s)
}

// LocationHold is how long a network identity is held after upstream rejects
// its exit location. It applies whether or not the breaker is enabled because
// the rejection is a property of the network, never of the account.
const LocationHold = 30 * time.Second

// HoldNetwork holds networkHash for d regardless of the breaker switch. It
// serves short network-scoped holds such as proxy geo-location rejections.
func (b *Breaker) HoldNetwork(networkHash, credentialHash string, class Class, d time.Duration) bool {
	if b == nil || networkHash == "" || d <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tripLocked(networkHash, credentialHash, string(class), BreakerSettings{Quarantine: d})
}

func (b *Breaker) tripLocked(networkHash, credentialHash, reason string, s BreakerSettings) bool {
	until := now().Add(s.Quarantine)
	if b.quarantined == nil {
		b.quarantined = make(map[string]Quarantine)
	}
	if existing, ok := b.quarantined[networkHash]; ok && !existing.Until.Before(until) {
		return false
	}
	q := Quarantine{NetworkHash: networkHash, Until: until, Reason: reason, CredentialHash: credentialHash}
	b.quarantined[networkHash] = q
	if b.loaded == nil {
		b.loaded = make(map[string]bool)
	}
	b.loaded[networkHash] = true
	b.persistQuarantineLocked(q, s.Quarantine)
	log.Warnf("antigravity risk guard: network identity %s quarantined until %s (reason=%s, trigger credential=%s); every credential behind it is refused locally until then",
		networkHash, until.UTC().Format(time.RFC3339), reason, credentialHash)
	return true
}

// Quarantined reports whether networkHash is quarantined now.
func (b *Breaker) Quarantined(networkHash string) (Quarantine, bool) {
	if b == nil || networkHash == "" {
		return Quarantine{}, false
	}
	at := now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadOneLocked(networkHash, at)
	q, ok := b.quarantined[networkHash]
	if !ok {
		return Quarantine{}, false
	}
	if !q.Until.After(at) {
		delete(b.quarantined, networkHash)
		if b.persist {
			if _, okLocal := kvstore.LocalKVClient(); okLocal {
				kvstore.KVDelBestEffort(context.Background(), breakerKVKey(networkHash))
			}
		}
		return Quarantine{}, false
	}
	return q, true
}

// Snapshot lists the open quarantines, earliest expiry first.
func (b *Breaker) Snapshot() []Quarantine {
	if b == nil {
		return nil
	}
	at := now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadIndexLocked(at)
	out := make([]Quarantine, 0, len(b.quarantined))
	for key, q := range b.quarantined {
		if !q.Until.After(at) {
			delete(b.quarantined, key)
			if b.persist {
				if _, okLocal := kvstore.LocalKVClient(); okLocal {
					kvstore.KVDelBestEffort(context.Background(), breakerKVKey(key))
				}
			}
			continue
		}
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out
}

// Clear lifts active network quarantines and resets fingerprint-429 counters
// for networkHash, or for every network identity when networkHash is empty.
// Both in-memory and persisted KV state are removed so cleared quarantines do
// not return after a restart or reload. It returns the number of active
// quarantines removed.
func (b *Breaker) Clear(networkHash string) int {
	if b == nil {
		return 0
	}
	at := now()
	b.mu.Lock()
	defer b.mu.Unlock()

	ctx := context.Background()
	_, hasKV := kvstore.LocalKVClient()

	if networkHash != "" {
		b.loadOneLocked(networkHash, at)
		cleared := 0
		if q, ok := b.quarantined[networkHash]; ok && q.Until.After(at) {
			cleared = 1
		}
		delete(b.quarantined, networkHash)
		delete(b.fingerprints, networkHash)
		if b.loaded == nil {
			b.loaded = make(map[string]bool)
		}
		b.loaded[networkHash] = true
		if b.persist && hasKV {
			kvstore.KVDelBestEffort(ctx, breakerKVKey(networkHash))
			var index []string
			if _, found := kvstore.KVGetJSONBestEffort(ctx, breakerKVIndexKey, &index); found {
				remaining := make([]string, 0, len(index))
				for _, hash := range index {
					if hash != "" && hash != networkHash {
						remaining = append(remaining, hash)
					}
				}
				if len(remaining) == 0 {
					kvstore.KVDelBestEffort(ctx, breakerKVIndexKey)
				} else if len(remaining) != len(index) {
					kvstore.KVSetJSONBestEffort(ctx, breakerKVIndexKey, remaining, 0)
				}
			}
		}
		if cleared > 0 {
			log.Infof("antigravity risk guard: manually cleared quarantine for network identity %s", networkHash)
		}
		return cleared
	}

	b.loadIndexLocked(at)
	hashes := make(map[string]struct{}, len(b.quarantined))
	cleared := 0
	for hash, q := range b.quarantined {
		hashes[hash] = struct{}{}
		if q.Until.After(at) {
			cleared++
		}
	}
	if b.persist && hasKV {
		var index []string
		if _, found := kvstore.KVGetJSONBestEffort(ctx, breakerKVIndexKey, &index); found {
			for _, hash := range index {
				if hash != "" {
					hashes[hash] = struct{}{}
				}
			}
		}
		for hash := range hashes {
			kvstore.KVDelBestEffort(ctx, breakerKVKey(hash))
		}
		kvstore.KVDelBestEffort(ctx, breakerKVIndexKey)
	}
	b.quarantined = nil
	b.fingerprints = nil
	b.loaded = nil
	b.indexLoaded = true
	if cleared > 0 {
		log.Infof("antigravity risk guard: manually cleared %d network quarantine(s)", cleared)
	}
	return cleared
}

// EventStat counts one class of risk events on a credential.
type EventStat struct {
	Count int64     `json:"count"`
	Last  time.Time `json:"last"`
}

// Events keeps credential-scoped risk event counters for operators.
type Events struct {
	mu     sync.Mutex
	byAuth map[string]map[Class]EventStat
}

var defaultEvents = &Events{}

// DefaultEvents returns the process-wide credential event counters.
func DefaultEvents() *Events { return defaultEvents }

func (e *Events) reset() {
	e.mu.Lock()
	e.byAuth = nil
	e.mu.Unlock()
}

// Record counts a risk event of class on credential authID.
func (e *Events) Record(authID string, class Class) {
	if e == nil || authID == "" || class == ClassNone {
		return
	}
	at := now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.byAuth == nil {
		e.byAuth = make(map[string]map[Class]EventStat)
	}
	stats := e.byAuth[authID]
	if stats == nil {
		stats = make(map[Class]EventStat)
		e.byAuth[authID] = stats
	}
	stat := stats[class]
	stat.Count++
	stat.Last = at
	stats[class] = stat
}

// Snapshot returns a copy of the counters for authID, or nil.
func (e *Events) Snapshot(authID string) map[string]EventStat {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	stats := e.byAuth[authID]
	if len(stats) == 0 {
		return nil
	}
	out := make(map[string]EventStat, len(stats))
	for class, stat := range stats {
		out[string(class)] = stat
	}
	return out
}
