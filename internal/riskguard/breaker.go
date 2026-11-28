package riskguard

import (
	"sort"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

const (
	defaultBreakerQuarantine = 30 * time.Minute
	defaultBreakerThreshold  = 3
	defaultBreakerWindow     = 10 * time.Minute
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
	quarantined  map[string]Quarantine
	fingerprints map[string][]time.Time
}

var defaultBreaker = &Breaker{}

// DefaultBreaker returns the process-wide network breaker.
func DefaultBreaker() *Breaker { return defaultBreaker }

func (b *Breaker) reset() {
	b.mu.Lock()
	b.quarantined = nil
	b.fingerprints = nil
	b.mu.Unlock()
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
	b.quarantined[networkHash] = Quarantine{NetworkHash: networkHash, Until: until, Reason: reason, CredentialHash: credentialHash}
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
	q, ok := b.quarantined[networkHash]
	if !ok {
		return Quarantine{}, false
	}
	if !q.Until.After(at) {
		delete(b.quarantined, networkHash)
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
	out := make([]Quarantine, 0, len(b.quarantined))
	for key, q := range b.quarantined {
		if !q.Until.After(at) {
			delete(b.quarantined, key)
			continue
		}
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out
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
