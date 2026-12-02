package antigravityrelay

import (
	"context"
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
	snapshot QuotaSnapshot
	loaded   bool // the persisted value was read
}

var (
	quotaMu      sync.Mutex
	quotaEntries = map[string]*quotaEntry{}
	quotaNow     = time.Now
)

const quotaKVPrefix = "cpa:antigravity-relay:quota:"

func quotaKVKey(authID string) string { return quotaKVPrefix + kvstore.HashKeyPart(authID) }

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
	switch method {
	case MethodFetchAvailableModels:
		items := parseModelQuota(root.Get("models"))
		apply = func(s *QuotaSnapshot) { s.Models = ModelsQuota{QueriedAt: &queriedAt, Items: items} }
	case MethodRetrieveUserQuotaSummary:
		groups := parseQuotaSummary(root)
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
	quotaMu.Lock()
	defer quotaMu.Unlock()
	entry := entryLocked(authID)
	apply(&entry.snapshot)
	// Persist under the lock so an older snapshot never overwrites a newer one.
	kvstore.KVSetJSONBestEffort(context.Background(), quotaKVKey(authID), entry.snapshot, 0)
	return true
}

// ResetQuotaForTest drops every stored snapshot from memory.
func ResetQuotaForTest() {
	quotaMu.Lock()
	quotaEntries = map[string]*quotaEntry{}
	projectEntries = map[string]*projectEntry{}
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
	s := parsed.UTC().Format(time.RFC3339)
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
