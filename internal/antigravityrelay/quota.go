package antigravityrelay

import (
	"bytes"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

// The relay reads quota and catalog metadata passively from Cloud Code and
// AICode responses as they pass through to the Antigravity CLI. It never asks
// for them itself.
const (
	MethodFetchAvailableModels     = "fetchAvailableModels"
	MethodRetrieveUserQuotaSummary = "retrieveUserQuotaSummary"
	MethodLoadCodeAssist           = "loadCodeAssist"
	MethodFetchConfig              = "fetchConfig"
	MethodFetchLicenses            = "fetchLicenses"
	MethodFetchQuotaStatus         = "fetchQuotaStatus"
)

// QuotaMethod reports whether a successful response of method carries quota.
func QuotaMethod(method string) bool {
	switch method {
	case MethodFetchAvailableModels, MethodRetrieveUserQuotaSummary, MethodLoadCodeAssist, MethodFetchLicenses, MethodFetchQuotaStatus:
		return true
	}
	return false
}

// ModelQuota is one model's remaining quota from fetchAvailableModels.
type ModelQuota struct {
	Model             string   `json:"model"`
	DisplayName       *string  `json:"display_name"`
	RemainingFraction *float64 `json:"remaining_fraction"`
	ResetTime         *string  `json:"reset_time"`
}

// ModelsQuota is the last fetchAvailableModels quota of a credential.
type ModelsQuota struct {
	QueriedAt *string      `json:"queried_at"`
	Items     []ModelQuota `json:"items"`
}

// QuotaBucket is one bucket of retrieveUserQuotaSummary.
type QuotaBucket struct {
	BucketID          string          `json:"bucket_id"`
	DisplayName       string          `json:"display_name"`
	Window            string          `json:"window"`
	RemainingFraction *float64        `json:"remaining_fraction"`
	RemainingAmount   json.RawMessage `json:"remaining_amount"`
	ResetTime         *string         `json:"reset_time"`
	Disabled          bool            `json:"disabled"`
}

// QuotaGroup is one group of retrieveUserQuotaSummary.
type QuotaGroup struct {
	DisplayName string        `json:"display_name"`
	Description string        `json:"description"`
	Buckets     []QuotaBucket `json:"buckets"`
}

// SummaryQuota is the last retrieveUserQuotaSummary of a credential.
type SummaryQuota struct {
	QueriedAt *string      `json:"queried_at"`
	Groups    []QuotaGroup `json:"groups"`
}

// CreditsQuota is the tier and credits from the last loadCodeAssist.
type CreditsQuota struct {
	QueriedAt        *string         `json:"queried_at"`
	Tier             *string         `json:"tier"`
	AvailableCredits json.RawMessage `json:"available_credits"`
}

// QuotaSnapshot is everything the relay has read about one credential.
type QuotaSnapshot struct {
	Models  ModelsQuota  `json:"models"`
	Summary SummaryQuota `json:"summary"`
	Credits CreditsQuota `json:"credits"`
}

func (s QuotaSnapshot) clone() QuotaSnapshot {
	out := s
	out.Models.Items = slices.Clone(s.Models.Items)
	out.Summary.Groups = make([]QuotaGroup, len(s.Summary.Groups))
	for i, group := range s.Summary.Groups {
		group.Buckets = slices.Clone(group.Buckets)
		out.Summary.Groups[i] = group
	}
	return out
}

// normalized fills nil lists and raw values so the JSON always has the
// documented shape.
func (s QuotaSnapshot) normalized() QuotaSnapshot {
	if s.Models.Items == nil {
		s.Models.Items = []ModelQuota{}
	}
	if s.Summary.Groups == nil {
		s.Summary.Groups = []QuotaGroup{}
	}
	for i := range s.Summary.Groups {
		if s.Summary.Groups[i].Buckets == nil {
			s.Summary.Groups[i].Buckets = []QuotaBucket{}
		}
		for j := range s.Summary.Groups[i].Buckets {
			if len(s.Summary.Groups[i].Buckets[j].RemainingAmount) == 0 {
				s.Summary.Groups[i].Buckets[j].RemainingAmount = json.RawMessage("null")
			}
		}
	}
	if len(s.Credits.AvailableCredits) == 0 {
		s.Credits.AvailableCredits = json.RawMessage("null")
	}
	return s
}

type quotaEntry struct {
	snapshot             QuotaSnapshot
	loaded               bool // the persisted value was read
	persistedContentJSON []byte
	persistedAt          time.Time
}

var (
	quotaMu                    sync.Mutex
	quotaEntries               = map[string]*quotaEntry{}
	exhaustedEntries           = map[string]*exhaustedEntry{}
	quotaRecoveryCallback      func(authID string, models []string)
	summaryCallback            func(string)
	availabilityChangeCallback func()
	quotaNow                   = time.Now
)

const (
	quotaKVPrefix                 = "cpa:antigravity-relay:quota:"
	quotaQueriedAtPersistInterval = 5 * time.Minute
	exhaustedKVPrefix             = "cpa:antigravity-relay:exhausted:"
	exhaustedClearMinFraction     = 0.01
	exhaustedClearDelta           = 0.005
	exhaustedMaxHorizon           = 14 * 24 * time.Hour
)

// ExhaustedModelRecord records that a model (and sibling models sharing its
// quota bucket) hit an upstream QUOTA_EXHAUSTED error even when Google's
// passive quota meter still reports a small positive fraction (e.g. 0.0004,
// which UIs display as 1%). The record remains active until ExhaustedUntil or
// until a newer quota snapshot shows the fraction rising above the recovery
// threshold (> max(ObservedFraction+0.005, 0.01)).
type ExhaustedModelRecord struct {
	Model            string    `json:"model"`
	BucketID         string    `json:"bucket_id,omitempty"`
	ExhaustedUntil   time.Time `json:"exhausted_until"`
	ObservedFraction *float64  `json:"observed_fraction,omitempty"`
	RecordedAt       time.Time `json:"recorded_at"`
}

type persistedExhaustedQuota struct {
	Models map[string]ExhaustedModelRecord `json:"models"`
}

type exhaustedEntry struct {
	models map[string]ExhaustedModelRecord
	loaded bool
}

func exhaustedKVKey(authID string) string { return exhaustedKVPrefix + kvstore.HashKeyPart(authID) }

func exhaustedEntryLocked(authID string) *exhaustedEntry {
	entry := exhaustedEntries[authID]
	if entry == nil {
		entry = &exhaustedEntry{models: map[string]ExhaustedModelRecord{}}
		exhaustedEntries[authID] = entry
	}
	if !entry.loaded {
		entry.loaded = true
		var persisted persistedExhaustedQuota
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), exhaustedKVKey(authID), &persisted); found && len(persisted.Models) > 0 {
			for k, rec := range persisted.Models {
				mk := strings.ToLower(strings.TrimSpace(k))
				if mk == "" {
					mk = strings.ToLower(strings.TrimSpace(rec.Model))
				}
				if mk == "" || rec.ExhaustedUntil.IsZero() {
					continue
				}
				rec.Model = mk
				entry.models[mk] = rec
			}
		}
	}
	return entry
}

// SetQuotaRecoveryCallback registers a callback invoked whenever a fresh
// passive quota snapshot clears one or more previously exhausted models for an
// auth credential.
func SetQuotaRecoveryCallback(cb func(authID string, models []string)) {
	quotaMu.Lock()
	quotaRecoveryCallback = cb
	quotaMu.Unlock()
}

func SetSummaryCallback(cb func(string)) {
	quotaMu.Lock()
	defer quotaMu.Unlock()
	summaryCallback = cb
}

// SetAvailabilityChangeCallback registers a non-blocking callback invoked when
// Antigravity quota or exhaustion state changes so SSE availability watchers
// wake immediately instead of waiting for a poll tick.
func SetAvailabilityChangeCallback(cb func()) {
	quotaMu.Lock()
	defer quotaMu.Unlock()
	availabilityChangeCallback = cb
}

func notifyAvailabilityChange() {
	quotaMu.Lock()
	cb := availabilityChangeCallback
	quotaMu.Unlock()
	if cb != nil {
		cb()
	}
}

func quotaKVKey(authID string) string { return quotaKVPrefix + kvstore.HashKeyPart(authID) }

func quotaSnapshotContentBytes(s QuotaSnapshot) []byte {
	normalized := s.clone().normalized()
	normalized.Models.QueriedAt = nil
	normalized.Summary.QueriedAt = nil
	normalized.Credits.QueriedAt = nil
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil
	}
	return raw
}

// entryLocked returns the entry of authID, reading the persisted snapshot the
// first time.
func entryLocked(authID string) *quotaEntry {
	entry := quotaEntries[authID]
	if entry == nil {
		entry = &quotaEntry{}
		quotaEntries[authID] = entry
	}
	if !entry.loaded {
		entry.loaded = true
		var persisted QuotaSnapshot
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), quotaKVKey(authID), &persisted); found {
			entry.snapshot = persisted
			entry.persistedContentJSON = quotaSnapshotContentBytes(persisted)
		}
	}
	return entry
}

// Quota returns the last quota read for authID, in the documented shape.
func Quota(authID string) QuotaSnapshot {
	quotaMu.Lock()
	defer quotaMu.Unlock()
	return entryLocked(authID).snapshot.clone().normalized()
}

// CaptureQuota parses body, a successful response of method relayed for
// authID, and stores what it says about quota. Bodies that do not parse are
// ignored.
func CaptureQuota(authID, method string, body []byte) bool {
	authID = strings.TrimSpace(authID)
	if authID == "" || len(body) == 0 || !ojson.ValidBytes(body) {
		return false
	}
	root := ojson.ParseBytes(body)
	if !root.IsObject() {
		return false
	}
	queriedAt := quotaNow().UTC().Format(time.RFC3339)
	var apply func(*QuotaSnapshot)
	freshSummary := false
	switch method {
	case MethodFetchAvailableModels:
		items := parseModelQuota(root.Get("models"))
		apply = func(s *QuotaSnapshot) { s.Models = ModelsQuota{QueriedAt: &queriedAt, Items: items} }
	case MethodRetrieveUserQuotaSummary:
		groups := parseQuotaSummary(root)
		freshSummary = len(groups) > 0
		apply = func(s *QuotaSnapshot) { s.Summary = SummaryQuota{QueriedAt: &queriedAt, Groups: groups} }
	case MethodLoadCodeAssist:
		credits := parseCredits(root)
		credits.QueriedAt = &queriedAt
		apply = func(s *QuotaSnapshot) { s.Credits = credits }
	case MethodFetchLicenses:
		credits := parseLicensesCredits(root)
		if credits.Tier == nil && len(credits.AvailableCredits) == 0 {
			return false
		}
		credits.QueriedAt = &queriedAt
		apply = func(s *QuotaSnapshot) { s.Credits = credits }
	case MethodFetchQuotaStatus:
		groups := parseQuotaSummary(root)
		freshSummary = len(groups) > 0
		items := parseModelQuota(root.Get("models"))
		if len(groups) == 0 && len(items) == 0 {
			return false
		}
		apply = func(s *QuotaSnapshot) {
			if len(groups) > 0 {
				s.Summary = SummaryQuota{QueriedAt: &queriedAt, Groups: groups}
			}
			if len(items) > 0 {
				s.Models = ModelsQuota{QueriedAt: &queriedAt, Items: items}
			}
		}
	default:
		return false
	}
	now := quotaNow().UTC()
	quotaMu.Lock()
	entry := entryLocked(authID)
	apply(&entry.snapshot)
	// Persist under the lock so an older snapshot never overwrites a newer one,
	// skipping redundant rewrites when only QueriedAt ticked within the refresh window.
	contentJSON := quotaSnapshotContentBytes(entry.snapshot)
	contentChanged := len(contentJSON) == 0 || len(entry.persistedContentJSON) == 0 || !bytes.Equal(contentJSON, entry.persistedContentJSON)
	if contentChanged || entry.persistedAt.IsZero() || now.Sub(entry.persistedAt) >= quotaQueriedAtPersistInterval {
		kvstore.KVSetJSONBestEffort(context.Background(), quotaKVKey(authID), entry.snapshot, 0)
		entry.persistedContentJSON = contentJSON
		entry.persistedAt = now
	}
	var recovered []string
	var cb func(authID string, models []string)
	if method == MethodFetchAvailableModels || method == MethodRetrieveUserQuotaSummary || method == MethodFetchQuotaStatus {
		recovered = reconcileExhaustedQuotaLocked(authID, method, entry.snapshot, now)
		if extra := freshHealthyRecoveryTokensLocked(method, entry.snapshot, now); len(extra) > 0 {
			for _, tok := range extra {
				if !slices.Contains(recovered, tok) {
					recovered = append(recovered, tok)
				}
			}
			slices.Sort(recovered)
		}
		cb = quotaRecoveryCallback
	}
	notify := summaryCallback
	availNotify := availabilityChangeCallback
	quotaMu.Unlock()
	if len(recovered) > 0 && cb != nil {
		cb(authID, recovered)
	}
	if freshSummary && notify != nil {
		notify(authID)
	}
	if availNotify != nil {
		availNotify()
	}
	return true
}

// ResetQuotaForTest drops every stored snapshot from memory.
func ResetQuotaForTest() {
	quotaMu.Lock()
	quotaEntries = map[string]*quotaEntry{}
	exhaustedEntries = map[string]*exhaustedEntry{}
	projectEntries = map[string]*projectEntry{}
	quotaRecoveryCallback = nil
	summaryCallback = nil
	availabilityChangeCallback = nil
	quotaMu.Unlock()
	ResetIsolationForTest()
}

// SetQuotaClockForTest replaces the clock behind queried_at; it returns a
// restore function.
func SetQuotaClockForTest(now func() time.Time) (restore func()) {
	quotaMu.Lock()
	prev := quotaNow
	quotaNow = now
	quotaMu.Unlock()
	return func() {
		quotaMu.Lock()
		quotaNow = prev
		quotaMu.Unlock()
	}
}

// parseModelQuota reads the models of fetchAvailableModels, a map from model
// ID to entry or a list of entries, keeping those that carry quotaInfo.
func parseModelQuota(models ojson.Result) []ModelQuota {
	items := []ModelQuota{}
	add := func(id string, entry ojson.Result) {
		info := entry.Get("quotaInfo")
		if !info.IsObject() {
			return
		}
		if id == "" {
			for _, key := range []string{"id", "name", "model"} {
				if v := entry.Get(key); v.Type == ojson.String && strings.TrimSpace(v.Str) != "" {
					id = v.Str
					break
				}
			}
		}
		if id = strings.TrimSpace(id); id == "" {
			return
		}
		items = append(items, ModelQuota{
			Model:             strings.Clone(id),
			DisplayName:       optionalString(entry.Get("displayName")),
			RemainingFraction: optionalNumber(info.Get("remainingFraction")),
			ResetTime:         optionalTime(info.Get("resetTime")),
		})
	}
	switch {
	case models.IsObject():
		models.ForEach(func(key, value ojson.Result) bool {
			add(key.String(), value)
			return true
		})
	case models.IsArray():
		for _, entry := range models.Array() {
			add("", entry)
		}
	}
	slices.SortFunc(items, func(a, b ModelQuota) int { return strings.Compare(a.Model, b.Model) })
	return items
}

// parseQuotaSummary reads the groups of retrieveUserQuotaSummary. Top-level
// buckets that no group lists form one more group without a name.
func parseQuotaSummary(root ojson.Result) []QuotaGroup {
	groups := []QuotaGroup{}
	grouped := map[string]bool{}
	for _, group := range root.Get("groups").Array() {
		out := QuotaGroup{
			DisplayName: strings.Clone(group.Get("displayName").String()),
			Description: strings.Clone(group.Get("description").String()),
			Buckets:     []QuotaBucket{},
		}
		for _, bucket := range group.Get("buckets").Array() {
			parsed := parseBucket(bucket)
			grouped[parsed.BucketID] = true
			out.Buckets = append(out.Buckets, parsed)
		}
		groups = append(groups, out)
	}
	var loose []QuotaBucket
	for _, bucket := range root.Get("buckets").Array() {
		parsed := parseBucket(bucket)
		if parsed.BucketID != "" && grouped[parsed.BucketID] {
			continue
		}
		loose = append(loose, parsed)
	}
	if len(loose) > 0 {
		groups = append(groups, QuotaGroup{Buckets: loose})
	}
	return groups
}

func parseBucket(bucket ojson.Result) QuotaBucket {
	window := bucket.Get("window")
	windowText := window.String()
	if window.IsObject() || window.IsArray() {
		windowText = window.Raw
	}
	return QuotaBucket{
		BucketID:          strings.Clone(bucket.Get("bucketId").String()),
		DisplayName:       strings.Clone(bucket.Get("displayName").String()),
		Window:            strings.Clone(windowText),
		RemainingFraction: optionalNumber(bucket.Get("remainingFraction")),
		RemainingAmount:   rawValue(bucket.Get("remainingAmount")),
		ResetTime:         optionalTime(bucket.Get("resetTime")),
		Disabled:          bucket.Get("disabled").Bool(),
	}
}

// parseCredits reads the tier and credits of loadCodeAssist: the paid tier
// when there is one, else the current tier.
func parseCredits(root ojson.Result) CreditsQuota {
	var credits CreditsQuota
	for _, path := range []string{"paidTier.id", "currentTier.id"} {
		if tier := optionalString(root.Get(path)); tier != nil {
			credits.Tier = tier
			break
		}
	}
	credits.AvailableCredits = rawValue(root.Get("paidTier.availableCredits"))
	return credits
}

// parseLicensesCredits reads tier and credit info from v1alpha:fetchLicenses.
func parseLicensesCredits(root ojson.Result) CreditsQuota {
	var credits CreditsQuota
	for _, path := range []string{"userTier.id", "userTier", "tier.id", "tier", "paidTier.id", "currentTier.id", "licenses.0.tier", "licenses.0.id"} {
		if tier := optionalString(root.Get(path)); tier != nil {
			credits.Tier = tier
			break
		}
	}
	for _, path := range []string{"availableCredits", "paidTier.availableCredits", "credits"} {
		if raw := rawValue(root.Get(path)); len(raw) > 0 {
			credits.AvailableCredits = raw
			break
		}
	}
	return credits
}

func optionalString(v ojson.Result) *string {
	if v.Type != ojson.String || strings.TrimSpace(v.Str) == "" {
		return nil
	}
	s := strings.Clone(v.Str)
	return &s
}

func optionalNumber(v ojson.Result) *float64 {
	switch v.Type {
	case ojson.Number:
		f := v.Num
		return &f
	case ojson.String:
		// Protobuf JSON may quote numbers.
		if f, err := strconv.ParseFloat(strings.TrimSpace(v.Str), 64); err == nil {
			return &f
		}
	}
	return nil
}

func optionalTime(v ojson.Result) *string {
	if v.Type != ojson.String {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v.Str))
	if err != nil {
		return nil
	}
	// Ceil sub-second reset timestamps upward so availability never reports a
	// bucket recovered up to 999ms before Google's actual reset instant.
	s := CeilTimeToSecond(parsed).UTC().Format(time.RFC3339)
	return &s
}

func rawValue(v ojson.Result) json.RawMessage {
	if !v.Exists() || v.Type == ojson.Null || v.Raw == "" {
		return nil
	}
	return json.RawMessage(strings.Clone(v.Raw))
}

// projectEntry is the Cloud Code project a credential's own loadCodeAssist
// answer named.
type projectEntry struct {
	project string
	loaded  bool
}

var projectEntries = map[string]*projectEntry{}

const projectKVPrefix = "cpa:antigravity-relay:project:"

func projectKVKey(authID string) string { return projectKVPrefix + kvstore.HashKeyPart(authID) }

type persistedProject struct {
	Project string `json:"project"`
}

func projectEntryLocked(authID string) *projectEntry {
	entry := projectEntries[authID]
	if entry == nil {
		entry = &projectEntry{}
		projectEntries[authID] = entry
	}
	if !entry.loaded {
		entry.loaded = true
		var persisted persistedProject
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), projectKVKey(authID), &persisted); found {
			entry.project = strings.TrimSpace(persisted.Project)
		}
	}
	return entry
}

// Project returns the project the last loadCodeAssist answer relayed for
// authID named, or "".
func Project(authID string) string {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return ""
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()
	return projectEntryLocked(authID).project
}

// CaptureProject stores the project of a loadCodeAssist answer relayed for
// authID: cloudaicompanionProject as a string or as {"id": ...}.
func CaptureProject(authID string, body []byte) bool {
	authID = strings.TrimSpace(authID)
	if authID == "" || len(body) == 0 || !ojson.ValidBytes(body) {
		return false
	}
	root := ojson.ParseBytes(body)
	project := ""
	for _, path := range []string{"cloudaicompanionProject", "cloudaicompanionProject.id"} {
		if value := root.Get(path); value.Type == ojson.String && strings.TrimSpace(value.Str) != "" {
			project = strings.Clone(strings.TrimSpace(value.Str))
			break
		}
	}
	if project == "" {
		return false
	}
	RecordProjectOwner(project, authID)
	quotaMu.Lock()
	defer quotaMu.Unlock()
	entry := projectEntryLocked(authID)
	if entry.project == project {
		return true
	}
	entry.project = project
	kvstore.KVSetJSONBestEffort(context.Background(), projectKVKey(authID), persistedProject{Project: project}, 0)
	return true
}

// CaptureResponse parses a copy of a successful relayed answer of method for
// authID: quota from fetchAvailableModels, retrieveUserQuotaSummary,
// loadCodeAssist, fetchLicenses and fetchQuotaStatus, catalog mappings from
// fetchConfig and fetchAvailableModels, and the project from loadCodeAssist.
func CaptureResponse(authID, method string, body []byte) {
	if method == MethodFetchConfig || method == MethodFetchAvailableModels {
		CaptureCatalog(method, body)
	}
	if !QuotaMethod(method) {
		return
	}
	CaptureQuota(authID, method, body)
	if method == MethodLoadCodeAssist {
		CaptureProject(authID, body)
	}
}

func cloneFloatPtr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func parseRFC3339Ptr(raw *string) (time.Time, bool) {
	if raw == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*raw))
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func sameQuotaBucket(failed, candidate ModelQuota) bool {
	if strings.EqualFold(strings.TrimSpace(failed.Model), strings.TrimSpace(candidate.Model)) {
		return true
	}
	ft, okF := parseRFC3339Ptr(failed.ResetTime)
	ct, okC := parseRFC3339Ptr(candidate.ResetTime)
	if !okF || !okC || absDuration(ft.Sub(ct)) > 15*time.Second {
		return false
	}
	if failed.RemainingFraction != nil && candidate.RemainingFraction != nil {
		if math.Abs(*failed.RemainingFraction-*candidate.RemainingFraction) <= 0.001 {
			return true
		}
		return *failed.RemainingFraction <= exhaustedClearMinFraction && *candidate.RemainingFraction <= exhaustedClearMinFraction
	}
	return failed.RemainingFraction == nil && candidate.RemainingFraction == nil
}

var effortTierSuffixes = []string{"-low", "-medium", "-high", "-xhigh"}

func effortSiblingModels(modelKey string) []string {
	out := []string{modelKey}
	for _, suffix := range effortTierSuffixes {
		if stem, ok := strings.CutSuffix(modelKey, suffix); ok && stem != "" {
			if !slices.Contains(out, stem) {
				out = append(out, stem)
			}
			for _, siblingSuffix := range effortTierSuffixes {
				cand := stem + siblingSuffix
				if !slices.Contains(out, cand) {
					out = append(out, cand)
				}
			}
			break
		}
	}
	return out
}

// EffortSiblingModels returns modelKey together with its Antigravity effort-tier
// siblings (both the bare stem and -low/-medium/-high/-xhigh variants) for quota
// and cooldown lookups.
func EffortSiblingModels(modelKey string) []string {
	modelKey = strings.ToLower(strings.TrimSpace(modelKey))
	if modelKey == "" {
		return nil
	}
	stem := modelKey
	for _, suffix := range effortTierSuffixes {
		if cut, ok := strings.CutSuffix(modelKey, suffix); ok && cut != "" {
			stem = cut
			break
		}
	}
	out := []string{modelKey}
	if !slices.Contains(out, stem) {
		out = append(out, stem)
	}
	for _, suffix := range effortTierSuffixes {
		cand := stem + suffix
		if !slices.Contains(out, cand) {
			out = append(out, cand)
		}
	}
	return out
}

func matchingSummaryBucket(summary SummaryQuota, resetAt time.Time, failedItem *ModelQuota) (string, *float64) {
	targetReset := resetAt
	if targetReset.IsZero() && failedItem != nil {
		targetReset, _ = parseRFC3339Ptr(failedItem.ResetTime)
	}
	if targetReset.IsZero() {
		return "", nil
	}
	var (
		bestID      string
		bestFrac    *float64
		bestLowFrac bool
		bestDiff    time.Duration
		found       bool
	)
	for _, group := range summary.Groups {
		for _, bucket := range group.Buckets {
			if strings.TrimSpace(bucket.BucketID) == "" {
				continue
			}
			bt, okBT := parseRFC3339Ptr(bucket.ResetTime)
			if !okBT {
				continue
			}
			diff := absDuration(bt.Sub(targetReset))
			if diff > 15*time.Minute {
				continue
			}
			lowFrac := bucket.RemainingFraction != nil && *bucket.RemainingFraction <= 0.05
			if !lowFrac && failedItem != nil && failedItem.RemainingFraction != nil && bucket.RemainingFraction != nil &&
				math.Abs(*bucket.RemainingFraction-*failedItem.RemainingFraction) <= 0.01 {
				lowFrac = true
			}
			// Stale summary snapshots can still show a higher remaining fraction
			// (e.g. 6.3% hours before exhaustion) while carrying the exact same
			// rolling reset_time; keep tight reset_time matches (<= 2m) so we
			// still associate the bucket, preferring low-fraction buckets first.
			if !lowFrac && diff > 2*time.Minute {
				continue
			}
			if !found {
				bestID = bucket.BucketID
				bestFrac = cloneFloatPtr(bucket.RemainingFraction)
				bestLowFrac = lowFrac
				bestDiff = diff
				found = true
				continue
			}
			better := false
			switch {
			case lowFrac && !bestLowFrac:
				better = true
			case lowFrac != bestLowFrac:
				better = false
			case bucket.RemainingFraction != nil && bestFrac != nil && *bucket.RemainingFraction+0.001 < *bestFrac:
				better = true
			case bucket.RemainingFraction != nil && bestFrac != nil && math.Abs(*bucket.RemainingFraction-*bestFrac) <= 0.001 && diff < bestDiff:
				better = true
			case bucket.RemainingFraction == nil && bestFrac == nil && diff < bestDiff:
				better = true
			}
			if better {
				bestID = bucket.BucketID
				bestFrac = cloneFloatPtr(bucket.RemainingFraction)
				bestLowFrac = lowFrac
				bestDiff = diff
			}
		}
	}
	return bestID, bestFrac
}

// RecordQuotaExhausted marks model (and sibling models sharing its exhausted
// quota bucket in the last passive snapshot) as durably exhausted for authID
// until resetAt or until a newer quota snapshot reports usage rising above the
// recovery threshold.
func RecordQuotaExhausted(authID, model string, resetAt time.Time) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	if authID == "" || modelKey == "" {
		return
	}
	now := quotaNow().UTC()
	quotaMu.Lock()
	defer quotaMu.Unlock()

	snap := entryLocked(authID).snapshot
	var failedItem *ModelQuota
	for i := range snap.Models.Items {
		if strings.EqualFold(strings.TrimSpace(snap.Models.Items[i].Model), modelKey) {
			cp := snap.Models.Items[i]
			failedItem = &cp
			break
		}
	}
	if resetAt.IsZero() || !resetAt.After(now) {
		if failedItem != nil {
			if snapReset, ok := parseRFC3339Ptr(failedItem.ResetTime); ok && snapReset.After(now) && snapReset.Sub(now) <= exhaustedMaxHorizon {
				if failedItem.RemainingFraction == nil || *failedItem.RemainingFraction <= exhaustedClearMinFraction {
					resetAt = snapReset
				}
			}
		}
		if resetAt.IsZero() || !resetAt.After(now) {
			return
		}
	}
	resetAt = CeilTimeToSecond(resetAt)

	bucketID, bucketFrac := matchingSummaryBucket(snap.Summary, resetAt, failedItem)
	if bucketID == "" {
		if weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey); weeklyID != "" {
			if resetAt.Sub(now) <= 6*time.Hour && fiveHourID != "" {
				bucketID = fiveHourID
			} else {
				bucketID = weeklyID
			}
		}
	}
	var observedFrac *float64
	if failedItem != nil && failedItem.RemainingFraction != nil {
		observedFrac = cloneFloatPtr(failedItem.RemainingFraction)
	} else if bucketFrac != nil && *bucketFrac <= 0.05 {
		observedFrac = cloneFloatPtr(bucketFrac)
	}

	targetModels := []string{modelKey}
	if failedItem != nil {
		for _, item := range snap.Models.Items {
			if sameQuotaBucket(*failedItem, item) {
				if mk := strings.ToLower(strings.TrimSpace(item.Model)); mk != "" && !slices.Contains(targetModels, mk) {
					targetModels = append(targetModels, mk)
				}
			}
		}
	} else {
		for _, sibling := range effortSiblingModels(modelKey) {
			if !slices.Contains(targetModels, sibling) {
				targetModels = append(targetModels, sibling)
			}
		}
	}

	ex := exhaustedEntryLocked(authID)
	for k, prev := range ex.models {
		if !prev.ExhaustedUntil.After(now) {
			delete(ex.models, k)
		}
	}
	for _, mk := range targetModels {
		rec := ExhaustedModelRecord{
			Model:            mk,
			BucketID:         bucketID,
			ExhaustedUntil:   resetAt,
			ObservedFraction: cloneFloatPtr(observedFrac),
			RecordedAt:       now,
		}
		if prev, ok := ex.models[mk]; ok && prev.ExhaustedUntil.After(rec.ExhaustedUntil) {
			rec.ExhaustedUntil = prev.ExhaustedUntil
		}
		ex.models[mk] = rec
	}
	kvstore.KVSetJSONBestEffort(context.Background(), exhaustedKVKey(authID), persistedExhaustedQuota{Models: ex.models}, 0)
	availNotify := availabilityChangeCallback
	if availNotify != nil {
		go availNotify()
	}
}

func shouldClearExhausted(rec ExhaustedModelRecord, newFrac float64, newReset time.Time, hasNewReset bool) (clear bool, backfill bool) {
	if rec.ObservedFraction != nil {
		threshold := max(*rec.ObservedFraction+exhaustedClearDelta, exhaustedClearMinFraction)
		return newFrac > threshold, false
	}
	if newFrac <= exhaustedClearMinFraction {
		return false, true
	}
	if newFrac >= 0.95 || (hasNewReset && newReset.After(rec.ExhaustedUntil.Add(5*time.Minute))) {
		return true, false
	}
	return false, true
}

func reconcileExhaustedQuotaLocked(authID, method string, snap QuotaSnapshot, now time.Time) []string {
	ex := exhaustedEntryLocked(authID)
	if len(ex.models) == 0 {
		return nil
	}
	modelMap := make(map[string]ModelQuota, len(snap.Models.Items))
	if method == MethodFetchAvailableModels || method == MethodFetchQuotaStatus {
		for _, item := range snap.Models.Items {
			if mk := strings.ToLower(strings.TrimSpace(item.Model)); mk != "" {
				modelMap[mk] = item
			}
		}
	}
	bucketMap := make(map[string]QuotaBucket)
	if method == MethodRetrieveUserQuotaSummary || method == MethodFetchQuotaStatus {
		for _, group := range snap.Summary.Groups {
			for _, bucket := range group.Buckets {
				if id := strings.TrimSpace(bucket.BucketID); id != "" {
					bucketMap[id] = bucket
				}
			}
		}
	}
	changed := false
	var cleared []string
	for mk, rec := range ex.models {
		if !rec.ExhaustedUntil.After(now) {
			delete(ex.models, mk)
			changed = true
			continue
		}
		checked := false
		if item, ok := modelMap[mk]; ok && item.RemainingFraction != nil {
			checked = true
			newReset, hasNewReset := parseRFC3339Ptr(item.ResetTime)
			clear, backfill := shouldClearExhausted(rec, *item.RemainingFraction, newReset, hasNewReset)
			if clear {
				delete(ex.models, mk)
				cleared = append(cleared, mk)
				changed = true
				continue
			}
			if backfill {
				rec.ObservedFraction = cloneFloatPtr(item.RemainingFraction)
				ex.models[mk] = rec
				changed = true
			}
		}
		if !checked && rec.BucketID == "" && len(bucketMap) > 0 {
			if matchedID, _ := matchingSummaryBucket(snap.Summary, rec.ExhaustedUntil, nil); matchedID != "" {
				rec.BucketID = matchedID
				ex.models[mk] = rec
				changed = true
			} else if weeklyID, fiveHourID := WeeklyBucketIDForModel(mk); weeklyID != "" {
				inferred := weeklyID
				if !rec.RecordedAt.IsZero() && rec.ExhaustedUntil.Sub(rec.RecordedAt) <= 6*time.Hour && fiveHourID != "" {
					inferred = fiveHourID
				}
				if _, exists := bucketMap[inferred]; exists {
					rec.BucketID = inferred
					ex.models[mk] = rec
					changed = true
				}
			}
		}
		if !checked && rec.BucketID != "" {
			if bucket, ok := bucketMap[rec.BucketID]; ok && bucket.RemainingFraction != nil {
				newReset, hasNewReset := parseRFC3339Ptr(bucket.ResetTime)
				clear, backfill := shouldClearExhausted(rec, *bucket.RemainingFraction, newReset, hasNewReset)
				if clear {
					delete(ex.models, mk)
					cleared = append(cleared, mk)
					changed = true
					continue
				}
				if backfill {
					rec.ObservedFraction = cloneFloatPtr(bucket.RemainingFraction)
					ex.models[mk] = rec
					changed = true
				}
			}
		}
	}
	if changed {
		kvstore.KVSetJSONBestEffort(context.Background(), exhaustedKVKey(authID), persistedExhaustedQuota{Models: ex.models}, 0)
	}
	slices.Sort(cleared)
	return cleared
}

// ClearModelQuotaExhausted clears an active durable exhaustion record for
// (authID, model) after a generate call for that model succeeds.
func ClearModelQuotaExhausted(authID, model string) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	if authID == "" || modelKey == "" {
		return
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()
	ex := exhaustedEntryLocked(authID)
	if _, ok := ex.models[modelKey]; !ok {
		return
	}
	delete(ex.models, modelKey)
	kvstore.KVSetJSONBestEffort(context.Background(), exhaustedKVKey(authID), persistedExhaustedQuota{Models: ex.models}, 0)
	availNotify := availabilityChangeCallback
	if availNotify != nil {
		go availNotify()
	}
}

// ClearAuthQuotaExhausted drops all durable exhaustion records for authID,
// for example when an operator resets quota on the credential.
func ClearAuthQuotaExhausted(authID string) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	quotaMu.Lock()
	ex := exhaustedEntryLocked(authID)
	if len(ex.models) == 0 {
		availNotify := availabilityChangeCallback
		quotaMu.Unlock()
		if availNotify != nil {
			availNotify()
		}
		return
	}
	ex.models = map[string]ExhaustedModelRecord{}
	availNotify := availabilityChangeCallback
	quotaMu.Unlock()
	kvstore.KVDelBestEffort(context.Background(), exhaustedKVKey(authID))
	if availNotify != nil {
		availNotify()
	}
}

// freshHealthyRecoveryTokensLocked inspects a fresh passive snapshot and
// returns model names (and "__family:gemini" / "__family:3p" family markers)
// whose quota is confirmed healthy so model-state quota cooldowns without an
// ex.models entry also clear early.
func freshHealthyRecoveryTokensLocked(method string, snap QuotaSnapshot, now time.Time) []string {
	var out []string
	if method == MethodFetchAvailableModels || method == MethodFetchQuotaStatus {
		for _, item := range snap.Models.Items {
			mk := strings.ToLower(strings.TrimSpace(item.Model))
			if mk == "" || item.RemainingFraction == nil {
				continue
			}
			if *item.RemainingFraction > exhaustedClearMinFraction {
				out = append(out, mk)
			}
		}
	}
	if method == MethodRetrieveUserQuotaSummary || method == MethodFetchQuotaStatus {
		checkFamily := func(weeklyID, fiveHourID, familyToken string) {
			seen := false
			healthy := true
			for _, group := range snap.Summary.Groups {
				for _, bucket := range group.Buckets {
					id := strings.TrimSpace(bucket.BucketID)
					if id != weeklyID && id != fiveHourID {
						continue
					}
					if bucket.Disabled {
						continue
					}
					if bucket.RemainingFraction == nil {
						continue
					}
					seen = true
					if *bucket.RemainingFraction <= exhaustedClearMinFraction {
						if rt, ok := parseRFC3339Ptr(bucket.ResetTime); !ok || rt.After(now) {
							healthy = false
						}
					}
				}
			}
			if seen && healthy {
				out = append(out, familyToken)
				for _, item := range snap.Models.Items {
					mk := strings.ToLower(strings.TrimSpace(item.Model))
					if mk == "" {
						continue
					}
					if w, _ := WeeklyBucketIDForModel(mk); w == weeklyID {
						out = append(out, mk)
					}
				}
			}
		}
		checkFamily("gemini-weekly", "gemini-5h", "__family:gemini")
		checkFamily("3p-weekly", "3p-5h", "__family:3p")
	}
	return out
}

func summaryOverridesStaleModelItem(snap QuotaSnapshot, modelKey string, now time.Time) bool {
	summaryAt, hasSummary := parseRFC3339Ptr(snap.Summary.QueriedAt)
	if !hasSummary {
		return false
	}
	modelsAt, hasModels := parseRFC3339Ptr(snap.Models.QueriedAt)
	if hasModels && !summaryAt.After(modelsAt) {
		return false
	}
	weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey)
	if weeklyID == "" {
		return false
	}
	seen := false
	for _, group := range snap.Summary.Groups {
		for _, bucket := range group.Buckets {
			id := strings.TrimSpace(bucket.BucketID)
			if id != weeklyID && id != fiveHourID {
				continue
			}
			if bucket.Disabled || bucket.RemainingFraction == nil {
				continue
			}
			seen = true
			if *bucket.RemainingFraction <= exhaustedClearMinFraction {
				if rt, ok := parseRFC3339Ptr(bucket.ResetTime); !ok || CeilTimeToSecond(rt).After(now) {
					return false
				}
			}
		}
	}
	return seen
}

func modelsOverrideStaleSummaryBucket(snap QuotaSnapshot, modelKey string, now time.Time) bool {
	modelsAt, hasModels := parseRFC3339Ptr(snap.Models.QueriedAt)
	if !hasModels {
		return false
	}
	summaryAt, hasSummary := parseRFC3339Ptr(snap.Summary.QueriedAt)
	if hasSummary && !modelsAt.After(summaryAt) {
		return false
	}
	siblings := EffortSiblingModels(modelKey)
	for _, item := range snap.Models.Items {
		itemKey := strings.ToLower(strings.TrimSpace(item.Model))
		if itemKey != modelKey && !slices.Contains(siblings, itemKey) {
			continue
		}
		if item.RemainingFraction != nil && *item.RemainingFraction > exhaustedClearMinFraction {
			return true
		}
	}
	return false
}

func modelQuotaExhaustedUntilLocked(authID, modelKey string, now time.Time) (time.Time, bool) {
	ex := exhaustedEntryLocked(authID)
	if rec, ok := ex.models[modelKey]; ok && CeilTimeToSecond(rec.ExhaustedUntil).After(now) {
		return CeilTimeToSecond(rec.ExhaustedUntil), true
	}
	siblings := EffortSiblingModels(modelKey)
	for _, sibling := range siblings {
		if sibling == modelKey {
			continue
		}
		if rec, ok := ex.models[sibling]; ok && CeilTimeToSecond(rec.ExhaustedUntil).After(now) {
			return CeilTimeToSecond(rec.ExhaustedUntil), true
		}
	}
	snap := entryLocked(authID).snapshot
	if !summaryOverridesStaleModelItem(snap, modelKey, now) {
		matchedExact := false
		for _, item := range snap.Models.Items {
			if !strings.EqualFold(strings.TrimSpace(item.Model), modelKey) {
				continue
			}
			matchedExact = true
			if item.RemainingFraction != nil && *item.RemainingFraction <= 0 {
				if resetAt, ok := parseRFC3339Ptr(item.ResetTime); ok {
					if ceiled := CeilTimeToSecond(resetAt); ceiled.After(now) {
						return ceiled, true
					}
				} else {
					// Zero remaining fraction with missing/unparseable resetTime
					// must fail closed as exhausted rather than available.
					return time.Time{}, true
				}
			}
			break
		}
		if !matchedExact {
			for _, item := range snap.Models.Items {
				itemKey := strings.ToLower(strings.TrimSpace(item.Model))
				if !slices.Contains(siblings, itemKey) {
					continue
				}
				if item.RemainingFraction != nil && *item.RemainingFraction <= 0 {
					if resetAt, ok := parseRFC3339Ptr(item.ResetTime); ok {
						if ceiled := CeilTimeToSecond(resetAt); ceiled.After(now) {
							return ceiled, true
						}
					} else {
						return time.Time{}, true
					}
				}
			}
		}
	}
	if !modelsOverrideStaleSummaryBucket(snap, modelKey, now) {
		if weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey); weeklyID != "" {
			var latest time.Time
			exhausted := false
			for _, group := range snap.Summary.Groups {
				for _, bucket := range group.Buckets {
					id := strings.TrimSpace(bucket.BucketID)
					if id != weeklyID && id != fiveHourID {
						continue
					}
					if bucket.Disabled || bucket.RemainingFraction == nil || *bucket.RemainingFraction > 0 {
						continue
					}
					if resetAt, ok := parseRFC3339Ptr(bucket.ResetTime); ok {
						if ceiled := CeilTimeToSecond(resetAt); ceiled.After(now) {
							exhausted = true
							if ceiled.After(latest) {
								latest = ceiled
							}
						}
					} else {
						exhausted = true
					}
				}
			}
			if exhausted {
				return latest, true
			}
		}
	}
	return time.Time{}, false
}

// ModelQuotaExhaustedUntil reports whether (authID, model) is currently marked
// exhausted (either from a prior 429 QUOTA_EXHAUSTED on that model/bucket or
// from an explicit zero remaining_fraction with a future or missing reset_time
// in the passive quota snapshot).
func ModelQuotaExhaustedUntil(authID, model string, now time.Time) (time.Time, bool) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	if authID == "" || modelKey == "" {
		return time.Time{}, false
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()
	return modelQuotaExhaustedUntilLocked(authID, modelKey, now)
}

func exhaustedBucketForModelLocked(authID, modelKey string, now time.Time) string {
	weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey)
	ex := exhaustedEntryLocked(authID)
	for _, key := range append([]string{modelKey}, EffortSiblingModels(modelKey)...) {
		if rec, ok := ex.models[key]; ok && CeilTimeToSecond(rec.ExhaustedUntil).After(now) && strings.TrimSpace(rec.BucketID) != "" {
			return strings.TrimSpace(rec.BucketID)
		}
	}
	snap := entryLocked(authID).snapshot
	if weeklyID != "" {
		for _, group := range snap.Summary.Groups {
			for _, bucket := range group.Buckets {
				id := strings.TrimSpace(bucket.BucketID)
				if id != weeklyID && id != fiveHourID {
					continue
				}
				if bucket.Disabled || bucket.RemainingFraction == nil || *bucket.RemainingFraction > 0 {
					continue
				}
				if resetAt, ok := parseRFC3339Ptr(bucket.ResetTime); !ok || CeilTimeToSecond(resetAt).After(now) {
					return id
				}
			}
		}
	}
	return weeklyID
}

// ExhaustedBucketForModel returns the specific Antigravity quota bucket ID
// (e.g. "gemini-5h", "gemini-weekly", "3p-5h", "3p-weekly") currently
// exhausting model for authID, falling back to WeeklyBucketIDForModel.
func ExhaustedBucketForModel(authID, model string, now time.Time) string {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	weeklyID, _ := WeeklyBucketIDForModel(modelKey)
	if authID == "" || modelKey == "" {
		return weeklyID
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()
	return exhaustedBucketForModelLocked(authID, modelKey, now)
}

// HasObservedCatalog reports whether authID has a non-empty observed
// fetchAvailableModels catalog.
func HasObservedCatalog(authID string) bool {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return false
	}
	quotaMu.Lock()
	hasItems := len(entryLocked(authID).snapshot.Models.Items) > 0
	quotaMu.Unlock()
	return hasItems
}

func supportsModelItems(items []ModelQuota, modelKey string) (supported bool, matchedHasFraction bool) {
	if len(items) == 0 {
		return false, false
	}
	hasExplicitEffort := false
	stem := modelKey
	for _, suffix := range effortTierSuffixes {
		if cut, ok := strings.CutSuffix(modelKey, suffix); ok && cut != "" {
			hasExplicitEffort = true
			stem = cut
			break
		}
	}
	siblings := EffortSiblingModels(modelKey)
	for _, item := range items {
		itemKey := strings.ToLower(strings.TrimSpace(item.Model))
		if itemKey == "" {
			continue
		}
		if itemKey == modelKey {
			return true, item.RemainingFraction != nil
		}
		if hasExplicitEffort {
			if itemKey == stem {
				return true, item.RemainingFraction != nil
			}
			continue
		}
		if slices.Contains(siblings, itemKey) {
			supported = true
			if item.RemainingFraction != nil {
				matchedHasFraction = true
			}
		}
	}
	return supported, matchedHasFraction
}

// SupportsModel reports whether authID's observed fetchAvailableModels catalog
// includes model. known is false when no non-empty model catalog has been
// observed yet for authID (callers treat unknown accounts as eligible so fresh
// credentials can complete their initial calls).
func SupportsModel(authID, model string) (supported bool, known bool) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	if authID == "" || modelKey == "" {
		return true, false
	}
	quotaMu.Lock()
	snap := entryLocked(authID).snapshot
	items := slices.Clone(snap.Models.Items)
	quotaMu.Unlock()
	if len(items) == 0 {
		return true, false
	}
	sup, _ := supportsModelItems(items, modelKey)
	return sup, true
}

// ModelBudgetConfirmed evaluates strict fail-closed budget confirmation for
// (authID, model) at now. It returns confirmed=true ONLY when:
//  1. authID has a non-empty observed fetchAvailableModels catalog that
//     explicitly includes model;
//  2. neither durable 429 exhaustion records nor observed model/summary quota
//     snapshots mark model (or its quota buckets) exhausted at now; and
//  3. at least one matching model item or non-disabled matching summary bucket
//     carries an observed remaining_fraction (confirming positive budget or an
//     elapsed ceiled reset on a previously verified bucket).
func ModelBudgetConfirmed(authID, model string, now time.Time) (confirmed bool, reason string, retryAt time.Time, bucket string) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey)
	if authID == "" || modelKey == "" {
		return false, "unverified_credentials", time.Time{}, weeklyID
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()

	snap := entryLocked(authID).snapshot
	if len(snap.Models.Items) == 0 {
		return false, "unverified_credentials", time.Time{}, weeklyID
	}
	supported, matchedHasFraction := supportsModelItems(snap.Models.Items, modelKey)
	if !supported {
		return false, "model_not_supported_by_plan", time.Time{}, weeklyID
	}
	if until, exhausted := modelQuotaExhaustedUntilLocked(authID, modelKey, now); exhausted {
		return false, "quota_exhausted", until, exhaustedBucketForModelLocked(authID, modelKey, now)
	}
	observedBudget := matchedHasFraction
	if !observedBudget && weeklyID != "" {
		for _, group := range snap.Summary.Groups {
			for _, b := range group.Buckets {
				id := strings.TrimSpace(b.BucketID)
				if (id == weeklyID || id == fiveHourID) && !b.Disabled && b.RemainingFraction != nil {
					observedBudget = true
					break
				}
			}
			if observedBudget {
				break
			}
		}
	}
	if !observedBudget {
		return false, "unverified_credentials", time.Time{}, weeklyID
	}
	return true, "ready", time.Time{}, weeklyID
}

// Tier returns the last observed subscription tier string for authID (such as
// "g1-pro-tier", "g1-ultra-tier", or "free-tier"), or "" if unknown.
func Tier(authID string) string {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return ""
	}
	quotaMu.Lock()
	tier := entryLocked(authID).snapshot.Credits.Tier
	quotaMu.Unlock()
	if tier == nil {
		return ""
	}
	return strings.TrimSpace(*tier)
}

// IsFreeTier reports whether authID's observed tier is a free tier.
// known is false when no tier has been observed yet.
func IsFreeTier(authID string) (isFree bool, known bool) {
	tier := strings.ToLower(Tier(authID))
	if tier == "" {
		return false, false
	}
	return strings.Contains(tier, "free"), true
}

// WeeklyBucketIDForModel maps an Antigravity model ID to its summary weekly
// and 5-hour quota bucket IDs.
func WeeklyBucketIDForModel(model string) (weeklyID, fiveHourID string) {
	lower := strings.ToLower(strings.TrimSpace(model))
	switch {
	case lower == "":
		return "", ""
	case strings.Contains(lower, "claude") || strings.Contains(lower, "gpt"):
		return "3p-weekly", "3p-5h"
	case strings.Contains(lower, "gemini"):
		return "gemini-weekly", "gemini-5h"
	default:
		return "", ""
	}
}

// DualWindowQuota captures both the weekly (long) and 5-hour (short) quota
// bucket state for one Antigravity model family ("gemini" or "3p").
type DualWindowQuota struct {
	WeeklyBucketID    string
	FiveHourBucketID  string
	ObservedAt        time.Time
	Exhausted         bool
	WeeklyRunning     bool
	WeeklyResetAt     time.Time
	WeeklyRemaining   float64
	HasFiveHour       bool
	FiveHourRunning   bool
	FiveHourResetAt   time.Time
	FiveHourRemaining float64
	FiveHourExpiredAt time.Time
}

// BucketDualWindowQuota inspects authID's effective quota summary for the
// explicit weekly and 5-hour bucket IDs (for example "gemini-weekly"/"gemini-5h"
// or "3p-weekly"/"3p-5h") without requiring a concrete model name.
func BucketDualWindowQuota(authID, weeklyID, fiveHourID string, now time.Time) DualWindowQuota {
	authID = strings.TrimSpace(authID)
	weeklyID = strings.TrimSpace(weeklyID)
	fiveHourID = strings.TrimSpace(fiveHourID)
	out := DualWindowQuota{
		WeeklyBucketID:   weeklyID,
		FiveHourBucketID: fiveHourID,
	}
	if authID == "" || weeklyID == "" {
		return out
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	snap := EffectiveQuota(authID, now)
	return dualWindowQuotaFromSnapshot(snap, weeklyID, fiveHourID, now)
}

func dualWindowQuotaFromSnapshot(snap QuotaSnapshot, weeklyID, fiveHourID string, now time.Time) DualWindowQuota {
	out := DualWindowQuota{
		WeeklyBucketID:   weeklyID,
		FiveHourBucketID: fiveHourID,
	}
	if queriedAt, ok := parseRFC3339Ptr(snap.Summary.QueriedAt); ok {
		out.ObservedAt = queriedAt
	}
	for _, group := range snap.Summary.Groups {
		for _, bucket := range group.Buckets {
			id := strings.TrimSpace(bucket.BucketID)
			if id != weeklyID && id != fiveHourID {
				continue
			}
			if bucket.Disabled || bucket.RemainingFraction == nil {
				continue
			}
			rem := min(max(*bucket.RemainingFraction, 0), 1)
			rt, hasReset := parseRFC3339Ptr(bucket.ResetTime)
			if rem <= 0 && hasReset && rt.After(now) {
				out.Exhausted = true
				return out
			}
			switch id {
			case weeklyID:
				if rem > 0 && hasReset && rt.After(now) {
					out.WeeklyResetAt = rt
					out.WeeklyRemaining = rem
					out.WeeklyRunning = true
				}
			case fiveHourID:
				out.HasFiveHour = true
				refAt := out.ObservedAt
				if refAt.IsZero() {
					refAt = now
				}
				// Google reports an unstarted gemini-5h bucket with
				// remainingFraction == 1 and a rolling resetTime == queriedAt + 5h
				// (sliding forward every second), whereas 3p-5h omits resetTime.
				rollingUnstarted := hasReset && rem >= 1.0 && rt.Sub(refAt) >= 5*time.Hour-90*time.Second
				if hasReset && rt.After(now) && !rollingUnstarted {
					out.FiveHourRunning = true
					out.FiveHourResetAt = rt
					out.FiveHourRemaining = rem
				} else {
					out.FiveHourRunning = false
					if hasReset && !rollingUnstarted {
						out.FiveHourExpiredAt = rt
						// An elapsed reset timestamp means the previous 5h window
						// already ended and replenished.
						out.FiveHourRemaining = 1
					} else {
						out.FiveHourRemaining = rem
					}
				}
			}
		}
	}
	return out
}

// ModelDualWindowQuota inspects authID's effective quota snapshot for model's
// weekly and 5-hour buckets ("gemini-weekly"+"gemini-5h" or "3p-weekly"+"3p-5h").
func ModelDualWindowQuota(authID, model string, now time.Time) DualWindowQuota {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	weeklyID, fiveHourID := WeeklyBucketIDForModel(modelKey)
	out := DualWindowQuota{
		WeeklyBucketID:   weeklyID,
		FiveHourBucketID: fiveHourID,
	}
	if authID == "" || weeklyID == "" {
		return out
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	if _, exhausted := ModelQuotaExhaustedUntil(authID, modelKey, now); exhausted {
		out.Exhausted = true
		return out
	}
	snap := EffectiveQuota(authID, now)
	siblings := EffortSiblingModels(modelKey)
	if !summaryOverridesStaleModelItem(snap, modelKey, now) {
		matchedExact := false
		for _, item := range snap.Models.Items {
			if !strings.EqualFold(strings.TrimSpace(item.Model), modelKey) {
				continue
			}
			matchedExact = true
			if item.RemainingFraction != nil && *item.RemainingFraction <= 0 {
				if rt, ok := parseRFC3339Ptr(item.ResetTime); ok && rt.After(now) {
					out.Exhausted = true
					return out
				}
			}
			break
		}
		if !matchedExact {
			for _, item := range snap.Models.Items {
				itemKey := strings.ToLower(strings.TrimSpace(item.Model))
				if !slices.Contains(siblings, itemKey) {
					continue
				}
				if item.RemainingFraction != nil && *item.RemainingFraction <= 0 {
					if rt, ok := parseRFC3339Ptr(item.ResetTime); ok && rt.After(now) {
						out.Exhausted = true
						return out
					}
				}
			}
		}
	}
	return dualWindowQuotaFromSnapshot(snap, weeklyID, fiveHourID, now)
}

// WeeklyBucketReset inspects authID's effective quota snapshot for model's
// weekly bucket. It reports whether the bucket (or model/5h sibling) is
// exhausted, and if not, whether a running weekly window with remaining quota
// was observed along with its reset timestamp.
func WeeklyBucketReset(authID, model string, now time.Time) (resetAt time.Time, exhausted bool, running bool) {
	dq := ModelDualWindowQuota(authID, model, now)
	if dq.Exhausted {
		return time.Time{}, true, false
	}
	if dq.WeeklyRunning {
		return dq.WeeklyResetAt, false, true
	}
	return time.Time{}, false, false
}

// ModelQuotaExhaustedRecordedAt returns when the active durable exhaustion
// record for (authID, model) was recorded, if known.
func ModelQuotaExhaustedRecordedAt(authID, model string, now time.Time) (time.Time, bool) {
	authID = strings.TrimSpace(authID)
	modelKey := strings.ToLower(strings.TrimSpace(model))
	if authID == "" || modelKey == "" {
		return time.Time{}, false
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()

	ex := exhaustedEntryLocked(authID)
	if rec, ok := ex.models[modelKey]; ok && rec.ExhaustedUntil.After(now) && !rec.RecordedAt.IsZero() {
		return rec.RecordedAt.UTC(), true
	}
	return time.Time{}, false
}

// HasActiveQuotaExhaustion reports whether authID currently has any active
// durable quota exhaustion record or an explicit zero-remaining quota bucket
// with a future reset time. Used to avoid binding brand-new control-plane
// sessions (model == "") to accounts that already exhausted a quota bucket.
func HasActiveQuotaExhaustion(authID string, now time.Time) bool {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return false
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()

	ex := exhaustedEntryLocked(authID)
	for _, rec := range ex.models {
		if rec.ExhaustedUntil.After(now) {
			return true
		}
	}
	snap := entryLocked(authID).snapshot
	for _, item := range snap.Models.Items {
		if item.RemainingFraction != nil && *item.RemainingFraction <= 0 {
			if resetAt, ok := parseRFC3339Ptr(item.ResetTime); ok && resetAt.After(now) {
				if !summaryOverridesStaleModelItem(snap, strings.ToLower(strings.TrimSpace(item.Model)), now) {
					return true
				}
			}
		}
	}
	for _, group := range snap.Summary.Groups {
		for _, bucket := range group.Buckets {
			if bucket.RemainingFraction != nil && *bucket.RemainingFraction <= 0 {
				if resetAt, ok := parseRFC3339Ptr(bucket.ResetTime); ok && resetAt.After(now) {
					return true
				}
			}
		}
	}
	return false
}

// QuotaBucketHealth counts how many known quota buckets (or model items when
// summary groups are absent) are currently usable vs exhausted for authID,
// taking durable 429 exhaustion clamps into account. known is false when no
// quota snapshot has been observed yet for authID.
func QuotaBucketHealth(authID string, now time.Time) (usable int, exhausted int, known bool) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return 0, 0, false
	}
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	snap := EffectiveQuota(authID, now)
	classify := func(rem *float64, resetTime *string) (isUsable bool, observed bool) {
		if rem == nil {
			return false, false
		}
		if *rem > 0 {
			return true, true
		}
		if resetAt, ok := parseRFC3339Ptr(resetTime); ok && !resetAt.After(now) {
			return true, true
		}
		return false, true
	}
	summaryObserved := 0
	for _, group := range snap.Summary.Groups {
		for _, bucket := range group.Buckets {
			isUsable, observed := classify(bucket.RemainingFraction, bucket.ResetTime)
			if !observed {
				continue
			}
			summaryObserved++
			if isUsable {
				usable++
			} else {
				exhausted++
			}
		}
	}
	if summaryObserved > 0 {
		return usable, exhausted, true
	}
	modelObserved := 0
	for _, item := range snap.Models.Items {
		isUsable, observed := classify(item.RemainingFraction, item.ResetTime)
		if !observed {
			continue
		}
		modelObserved++
		if isUsable {
			usable++
		} else {
			exhausted++
		}
	}
	if modelObserved > 0 {
		return usable, exhausted, true
	}
	return 0, 0, false
}

// HasAvailableQuotaBucket reports whether authID has at least one known quota
// bucket or model that is not currently exhausted (taking durable 429
// exhaustion clamps into account). known is false when no quota snapshot has
// been observed yet for authID.
func HasAvailableQuotaBucket(authID string, now time.Time) (available bool, known bool) {
	usable, _, ok := QuotaBucketHealth(authID, now)
	return usable > 0, ok
}

// EffectiveQuota returns Quota(authID) with actively exhausted models and
// summary buckets clamped to remaining_fraction 0 so callers (such as the
// management quota view) do not display a misleading 1% when requests on that
// bucket already failed with QUOTA_EXHAUSTED.
func EffectiveQuota(authID string, now time.Time) QuotaSnapshot {
	authID = strings.TrimSpace(authID)
	if now.IsZero() {
		now = quotaNow().UTC()
	}
	quotaMu.Lock()
	snap := entryLocked(authID).snapshot.clone().normalized()
	ex := exhaustedEntryLocked(authID)
	type exhaustedResetWindow struct {
		until      time.Time
		recordedAt time.Time
	}
	exhaustedModels := map[string]time.Time{}
	exhaustedBuckets := map[string]time.Time{}
	exhaustedResets := make([]exhaustedResetWindow, 0, 4)
	for mk, rec := range ex.models {
		if !rec.ExhaustedUntil.After(now) {
			continue
		}
		exhaustedModels[mk] = rec.ExhaustedUntil
		if rec.BucketID != "" {
			if prev, ok := exhaustedBuckets[rec.BucketID]; !ok || rec.ExhaustedUntil.After(prev) {
				exhaustedBuckets[rec.BucketID] = rec.ExhaustedUntil
			}
		} else {
			seen := false
			for i := range exhaustedResets {
				if absDuration(exhaustedResets[i].until.Sub(rec.ExhaustedUntil)) <= 5*time.Second {
					if rec.RecordedAt.After(exhaustedResets[i].recordedAt) {
						exhaustedResets[i].recordedAt = rec.RecordedAt
					}
					seen = true
					break
				}
			}
			if !seen {
				exhaustedResets = append(exhaustedResets, exhaustedResetWindow{
					until:      rec.ExhaustedUntil,
					recordedAt: rec.RecordedAt,
				})
			}
		}
	}
	quotaMu.Unlock()

	if len(exhaustedModels) == 0 && len(exhaustedBuckets) == 0 {
		return snap
	}
	for i := range snap.Models.Items {
		mk := strings.ToLower(strings.TrimSpace(snap.Models.Items[i].Model))
		if until, ok := exhaustedModels[mk]; ok {
			zero := 0.0
			snap.Models.Items[i].RemainingFraction = &zero
			if snap.Models.Items[i].ResetTime == nil {
				s := until.UTC().Format(time.RFC3339)
				snap.Models.Items[i].ResetTime = &s
			}
		}
	}
	summaryQueriedAt, hasSummaryQueriedAt := parseRFC3339Ptr(snap.Summary.QueriedAt)
	for g := range snap.Summary.Groups {
		for b := range snap.Summary.Groups[g].Buckets {
			bucket := &snap.Summary.Groups[g].Buckets[b]
			id := strings.TrimSpace(bucket.BucketID)
			clampUntil, shouldClamp := exhaustedBuckets[id]
			if !shouldClamp && len(exhaustedResets) > 0 {
				if bt, okBT := parseRFC3339Ptr(bucket.ResetTime); okBT {
					for _, w := range exhaustedResets {
						if absDuration(bt.Sub(w.until)) > 2*time.Minute {
							continue
						}
						isStale := !hasSummaryQueriedAt || w.recordedAt.IsZero() || !summaryQueriedAt.After(w.recordedAt.Add(time.Minute))
						isLow := bucket.RemainingFraction != nil && *bucket.RemainingFraction <= exhaustedClearMinFraction
						if isStale || isLow {
							clampUntil = w.until
							shouldClamp = true
							break
						}
					}
				}
			}
			if shouldClamp {
				zero := 0.0
				bucket.RemainingFraction = &zero
				if bucket.ResetTime == nil {
					s := clampUntil.UTC().Format(time.RFC3339)
					bucket.ResetTime = &s
				}
			}
		}
	}
	return snap
}
