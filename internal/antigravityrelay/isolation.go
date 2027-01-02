package antigravityrelay

import (
	"container/list"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	log "github.com/sirupsen/logrus"
)

const (
	// relayIsolationTTL matches the 7-day thought-signature ownership lease so
	// conversation ID ownership, remaps, session affinity and ban tombstones
	// survive idle periods and proxy restarts.
	relayIsolationTTL = 7 * 24 * time.Hour

	relayIsolationCacheCapacity = 16384

	projectOwnerKVPrefix     = "cpa:ag-relay:projown:v1:"
	expToModelKVPrefix       = "cpa:ag-relay:exp2model:v1:"
	enumToModelKVPrefix      = "cpa:ag-relay:enum2model:v1:"
	idOwnerKVPrefix          = "cpa:ag-relay:idown:v1:"
	idRemapKVPrefix          = "cpa:ag-relay:idmap:v1:"
	sessionBindingKVPrefix   = "cpa:ag-relay:sessbind:v1:"
	convBindingKVPrefix      = "cpa:ag-relay:convbind:v1:"
	suspendedSessionKVPrefix = "cpa:ag-relay:suspended:v1:"
	switchoverGateKVPrefix   = "cpa:ag-relay:switchgate:v1:"
	generateBindingKVPrefix  = "cpa:ag-relay:genbind:v1:"
)

// ExternalIDOwnerSentinel marks conversation IDs that arrived with pre-existing
// history the proxy never created (for example, a thread started directly
// against Google before switching onto the relay). Any credential that later
// receives those IDs treats them as foreign and remaps them.
const ExternalIDOwnerSentinel = "external"

type persistedStringValue struct {
	Value string `json:"value"`
}

type stringLRUEntry struct {
	key   string
	value string
}

type boundedStringLRU struct {
	capacity int
	order    *list.List
	entries  map[string]*list.Element
}

func newBoundedStringLRU(capacity int) *boundedStringLRU {
	return &boundedStringLRU{
		capacity: capacity,
		order:    list.New(),
		entries:  make(map[string]*list.Element),
	}
}

func (c *boundedStringLRU) Get(key string) (string, bool) {
	if elem, ok := c.entries[key]; ok {
		c.order.MoveToFront(elem)
		return elem.Value.(stringLRUEntry).value, true
	}
	return "", false
}

func (c *boundedStringLRU) Set(key, value string) {
	if elem, ok := c.entries[key]; ok {
		elem.Value = stringLRUEntry{key: key, value: value}
		c.order.MoveToFront(elem)
		return
	}
	elem := c.order.PushFront(stringLRUEntry{key: key, value: value})
	c.entries[key] = elem
	if c.capacity > 0 && c.order.Len() > c.capacity {
		if back := c.order.Back(); back != nil {
			c.order.Remove(back)
			delete(c.entries, back.Value.(stringLRUEntry).key)
		}
	}
}

func (c *boundedStringLRU) Delete(key string) {
	if elem, ok := c.entries[key]; ok {
		c.order.Remove(elem)
		delete(c.entries, key)
	}
}

var (
	isolationMu       sync.Mutex
	isolationNow      = time.Now
	projectOwners     = newBoundedStringLRU(relayIsolationCacheCapacity)
	expToModel        = newBoundedStringLRU(relayIsolationCacheCapacity)
	enumToModel       = newBoundedStringLRU(relayIsolationCacheCapacity)
	idOwners          = newBoundedStringLRU(relayIsolationCacheCapacity)
	idRemaps          = newBoundedStringLRU(relayIsolationCacheCapacity)
	sessionBindings   = newBoundedStringLRU(relayIsolationCacheCapacity)
	convBindings      = newBoundedStringLRU(relayIsolationCacheCapacity)
	suspendedBindings = newBoundedStringLRU(relayIsolationCacheCapacity)
	switchoverGates   = newBoundedStringLRU(relayIsolationCacheCapacity)
	generateBindings  = newBoundedStringLRU(relayIsolationCacheCapacity)
)

func currentIsolationNow() time.Time {
	isolationMu.Lock()
	fn := isolationNow
	isolationMu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// SetIsolationNowForTest replaces the clock used for isolation timestamp
// recording and returns a restore function.
func SetIsolationNowForTest(fn func() time.Time) func() {
	isolationMu.Lock()
	prev := isolationNow
	if fn == nil {
		isolationNow = time.Now
	} else {
		isolationNow = fn
	}
	isolationMu.Unlock()
	return func() {
		isolationMu.Lock()
		isolationNow = prev
		isolationMu.Unlock()
	}
}

// ResetIsolationForTest drops every in-memory isolation, affinity and
// tombstone entry. Persisted KV entries stay untouched so restart tests can
// clear memory and reload from BoltStore.
func ResetIsolationForTest() {
	isolationMu.Lock()
	projectOwners = newBoundedStringLRU(relayIsolationCacheCapacity)
	expToModel = newBoundedStringLRU(relayIsolationCacheCapacity)
	enumToModel = newBoundedStringLRU(relayIsolationCacheCapacity)
	idOwners = newBoundedStringLRU(relayIsolationCacheCapacity)
	idRemaps = newBoundedStringLRU(relayIsolationCacheCapacity)
	sessionBindings = newBoundedStringLRU(relayIsolationCacheCapacity)
	convBindings = newBoundedStringLRU(relayIsolationCacheCapacity)
	suspendedBindings = newBoundedStringLRU(relayIsolationCacheCapacity)
	switchoverGates = newBoundedStringLRU(relayIsolationCacheCapacity)
	generateBindings = newBoundedStringLRU(relayIsolationCacheCapacity)
	isolationMu.Unlock()
}

// IsSharedProject reports whether project is one of Google's shared/sentinel
// project identifiers rather than a personal per-account GCP project.
func IsSharedProject(project string) bool {
	switch strings.ToLower(strings.TrimSpace(project)) {
	case "", "aicode-consumers", "agy-sobi-project", "outside-of-project", "projects/default-cli-project":
		return true
	}
	return false
}

func projectOwnerKVKey(project string) string {
	return projectOwnerKVPrefix + kvstore.HashKeyPart(strings.TrimSpace(project))
}

func lruSet(lru *boundedStringLRU, key, value string) {
	lru.Set(key, value)
}

// RecordProjectOwner remembers which credential owns a personal Cloud Code
// project ID so another credential never sends it by mistake.
func RecordProjectOwner(project, authID string) {
	project = strings.TrimSpace(project)
	authID = strings.TrimSpace(authID)
	if project == "" || authID == "" || IsSharedProject(project) {
		return
	}
	isolationMu.Lock()
	if existing, ok := projectOwners.Get(project); ok && existing == authID {
		isolationMu.Unlock()
		return
	}
	lruSet(projectOwners, project, authID)
	isolationMu.Unlock()
	kvstore.KVSetJSONBestEffort(context.Background(), projectOwnerKVKey(project), persistedStringValue{Value: authID}, 0)
}

// ProjectOwner returns the credential that owns personal project, or "".
func ProjectOwner(project string) string {
	project = strings.TrimSpace(project)
	if project == "" || IsSharedProject(project) {
		return ""
	}
	isolationMu.Lock()
	if owner, ok := projectOwners.Get(project); ok {
		isolationMu.Unlock()
		return owner
	}
	isolationMu.Unlock()
	var persisted persistedStringValue
	if _, found := kvstore.KVGetJSONBestEffort(context.Background(), projectOwnerKVKey(project), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
		owner := strings.TrimSpace(persisted.Value)
		isolationMu.Lock()
		lruSet(projectOwners, project, owner)
		isolationMu.Unlock()
		return owner
	}
	return ""
}

// CaptureCatalog passively records AICode experience-to-model and
// model_enum-to-model mappings from relayed fetchConfig and
// fetchAvailableModels responses.
func CaptureCatalog(method string, body []byte) {
	if len(body) == 0 || !ojson.ValidBytes(body) {
		return
	}
	root := ojson.ParseBytes(body)
	if !root.IsObject() {
		return
	}
	switch method {
	case MethodFetchConfig:
		for _, exp := range root.Get("availableExperiences").Array() {
			expName := strings.TrimSpace(exp.Get("name").String())
			modelID := strings.TrimSpace(exp.Get("model.modelId").String())
			enumName := strings.TrimSpace(exp.Get("surfaceConfig.clientModelEnumName").String())
			if modelID == "" {
				continue
			}
			if expName != "" {
				recordCatalogMapping(expToModel, expToModelKVPrefix, expName, modelID)
			}
			if enumName != "" {
				recordCatalogMapping(enumToModel, enumToModelKVPrefix, enumName, modelID)
			}
		}
	case MethodFetchAvailableModels:
		models := root.Get("models")
		record := func(modelID string, entry ojson.Result) {
			modelID = strings.TrimSpace(modelID)
			if modelID == "" {
				for _, key := range []string{"id", "name"} {
					if v := strings.TrimSpace(entry.Get(key).String()); v != "" {
						modelID = v
						break
					}
				}
			}
			enumName := strings.TrimSpace(entry.Get("model").String())
			if modelID != "" && enumName != "" && strings.HasPrefix(enumName, "MODEL_") {
				recordCatalogMapping(enumToModel, enumToModelKVPrefix, enumName, modelID)
			}
		}
		if models.IsObject() {
			models.ForEach(func(key, val ojson.Result) bool {
				record(key.String(), val)
				return true
			})
		} else if models.IsArray() {
			for _, entry := range models.Array() {
				record("", entry)
			}
		}
	}
}

func recordCatalogMapping(lru *boundedStringLRU, kvPrefix, key, modelID string) {
	isolationMu.Lock()
	if existing, ok := lru.Get(key); ok && existing == modelID {
		isolationMu.Unlock()
		return
	}
	lruSet(lru, key, modelID)
	isolationMu.Unlock()
	kvstore.KVSetJSONBestEffort(context.Background(), kvPrefix+kvstore.HashKeyPart(key), persistedStringValue{Value: modelID}, relayIsolationTTL)
}

func lookupCatalogMapping(lru *boundedStringLRU, kvPrefix, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	isolationMu.Lock()
	if val, ok := lru.Get(key); ok {
		isolationMu.Unlock()
		return val
	}
	isolationMu.Unlock()
	var persisted persistedStringValue
	if _, found := kvstore.KVGetJSONBestEffort(context.Background(), kvPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
		val := strings.TrimSpace(persisted.Value)
		isolationMu.Lock()
		lruSet(lru, key, val)
		isolationMu.Unlock()
		return val
	}
	return ""
}

// ResolveModel resolves a v1alpha request's model ID from its aicode.experience
// and labels.model_enum using passively captured catalog responses, falling
// back to the experience name or enum when no catalog mapping was seen yet.
func ResolveModel(experience, modelEnum string) string {
	experience = strings.TrimSpace(experience)
	modelEnum = strings.TrimSpace(modelEnum)
	if experience != "" {
		if modelID := lookupCatalogMapping(expToModel, expToModelKVPrefix, experience); modelID != "" {
			return modelID
		}
	}
	if modelEnum != "" {
		if modelID := lookupCatalogMapping(enumToModel, enumToModelKVPrefix, modelEnum); modelID != "" {
			return modelID
		}
	}
	if experience != "" {
		return experience
	}
	return modelEnum
}

// ExtractRequestModel returns the model name of a relayed Cloud Code
// (v1internal) or AICode (v1alpha) request body.
func ExtractRequestModel(api string, body []byte) string {
	if len(body) == 0 || api == APIUserinfo {
		return ""
	}
	if value := ojson.GetBytesNoCopy(body, "model"); value.Type == ojson.String {
		if model := strings.TrimSpace(value.Str); model != "" {
			return strings.Clone(model)
		}
	}
	if api != APIAICode {
		return ""
	}
	experience := ""
	for _, path := range []string{"aicode.experience", "request.aicode.experience"} {
		if v := ojson.GetBytesNoCopy(body, path); v.Type == ojson.String && strings.TrimSpace(v.Str) != "" {
			experience = strings.Clone(strings.TrimSpace(v.Str))
			break
		}
	}
	modelEnum := ""
	for _, path := range []string{"labels.model_enum", "request.labels.model_enum"} {
		if v := ojson.GetBytesNoCopy(body, path); v.Type == ojson.String && strings.TrimSpace(v.Str) != "" {
			modelEnum = strings.Clone(strings.TrimSpace(v.Str))
			break
		}
	}
	return ResolveModel(experience, modelEnum)
}

func idOwnerCacheKey(kind, rawID string) string {
	return kind + "\x00" + rawID
}

func idOwnerKVKey(kind, rawID string) string {
	return idOwnerKVPrefix + kvstore.HashKeyPart(kind+":"+rawID)
}

// OwnerForID returns the owning credential scope hash for (kind, rawID), or ""
// when no credential has claimed it yet.
func OwnerForID(kind, rawID string) string {
	kind = strings.TrimSpace(kind)
	rawID = strings.TrimSpace(rawID)
	if kind == "" || rawID == "" {
		return ""
	}
	cacheKey := idOwnerCacheKey(kind, rawID)
	isolationMu.Lock()
	if owner, ok := idOwners.Get(cacheKey); ok {
		isolationMu.Unlock()
		return owner
	}
	isolationMu.Unlock()
	var persisted persistedStringValue
	if _, found := kvstore.KVGetJSONBestEffort(context.Background(), idOwnerKVKey(kind, rawID), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
		owner := strings.TrimSpace(persisted.Value)
		isolationMu.Lock()
		lruSet(idOwners, cacheKey, owner)
		isolationMu.Unlock()
		return owner
	}
	return ""
}

// ClaimIDOwner claims first-owner provenance of (kind, rawID) under ownerHash
// and returns the winning ownerHash (which differs from ownerHash when another
// credential already owned rawID).
func ClaimIDOwner(kind, rawID, ownerHash string) string {
	kind = strings.TrimSpace(kind)
	rawID = strings.TrimSpace(rawID)
	ownerHash = strings.TrimSpace(ownerHash)
	if kind == "" || rawID == "" || ownerHash == "" {
		return ""
	}
	if existing := OwnerForID(kind, rawID); existing != "" {
		return existing
	}
	kvKey := idOwnerKVKey(kind, rawID)
	ctx := context.Background()
	encoded, errMarshal := json.Marshal(persistedStringValue{Value: ownerHash})
	winner := ownerHash
	if errMarshal == nil && !kvstore.KVSetNXBestEffort(ctx, kvKey, encoded, relayIsolationTTL) {
		var persisted persistedStringValue
		if _, found := kvstore.KVGetJSONBestEffort(ctx, kvKey, &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			winner = strings.TrimSpace(persisted.Value)
		}
	}
	cacheKey := idOwnerCacheKey(kind, rawID)
	isolationMu.Lock()
	if existing, ok := idOwners.Get(cacheKey); ok && existing != "" {
		winner = existing
	} else {
		lruSet(idOwners, cacheKey, winner)
	}
	isolationMu.Unlock()
	return winner
}

func idRemapCacheKey(scopeHash, kind, rawID string) string {
	return scopeHash + "\x00" + kind + "\x00" + rawID
}

func idRemapKVKey(scopeHash, kind, rawID string) string {
	return idRemapKVPrefix + kvstore.HashKeyPart(scopeHash+":"+kind+":"+rawID)
}

// LookupIDRemap returns the deterministic remapped ID previously created for
// (scopeHash, kind, rawID), or "".
func LookupIDRemap(scopeHash, kind, rawID string) string {
	scopeHash = strings.TrimSpace(scopeHash)
	kind = strings.TrimSpace(kind)
	rawID = strings.TrimSpace(rawID)
	if scopeHash == "" || kind == "" || rawID == "" {
		return ""
	}
	cacheKey := idRemapCacheKey(scopeHash, kind, rawID)
	isolationMu.Lock()
	if mapped, ok := idRemaps.Get(cacheKey); ok {
		isolationMu.Unlock()
		return mapped
	}
	isolationMu.Unlock()
	var persisted persistedStringValue
	if _, found := kvstore.KVGetJSONBestEffort(context.Background(), idRemapKVKey(scopeHash, kind, rawID), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
		mapped := strings.TrimSpace(persisted.Value)
		isolationMu.Lock()
		lruSet(idRemaps, cacheKey, mapped)
		isolationMu.Unlock()
		return mapped
	}
	return ""
}

// RecordIDRemap stores (scopeHash, kind, rawID) -> mappedID in memory and KV.
func RecordIDRemap(scopeHash, kind, rawID, mappedID string) {
	scopeHash = strings.TrimSpace(scopeHash)
	kind = strings.TrimSpace(kind)
	rawID = strings.TrimSpace(rawID)
	mappedID = strings.TrimSpace(mappedID)
	if scopeHash == "" || kind == "" || rawID == "" || mappedID == "" {
		return
	}
	cacheKey := idRemapCacheKey(scopeHash, kind, rawID)
	isolationMu.Lock()
	lruSet(idRemaps, cacheKey, mappedID)
	isolationMu.Unlock()
	kvstore.KVSetJSONBestEffort(context.Background(), idRemapKVKey(scopeHash, kind, rawID), persistedStringValue{Value: mappedID}, relayIsolationTTL)
}

// RemapUUIDForScope returns a stable, credential-scoped UUIDv4 replacement for
// rawID, persisted in KV so subsequent turns and restarts stay consistent on
// the target credential. The replacement is also claimed as owned by scopeHash.
func RemapUUIDForScope(scopeHash, kind, rawID string, avoid ...string) string {
	scopeHash = strings.TrimSpace(scopeHash)
	kind = strings.TrimSpace(kind)
	rawID = strings.TrimSpace(rawID)
	if scopeHash == "" || kind == "" || rawID == "" {
		return rawID
	}
	if existing := LookupIDRemap(scopeHash, kind, rawID); existing != "" && existing != rawID {
		return existing
	}
	isAvoided := func(candidate string) bool {
		if candidate == rawID {
			return true
		}
		for _, bad := range avoid {
			if bad != "" && candidate == bad {
				return true
			}
		}
		return false
	}
	var candidate string
	for {
		candidate = uuid.NewString()
		if !isAvoided(candidate) {
			break
		}
	}
	kvKey := idRemapKVKey(scopeHash, kind, rawID)
	ctx := context.Background()
	encoded, errMarshal := json.Marshal(persistedStringValue{Value: candidate})
	winner := candidate
	if errMarshal == nil && !kvstore.KVSetNXBestEffort(ctx, kvKey, encoded, relayIsolationTTL) {
		var persisted persistedStringValue
		if _, found := kvstore.KVGetJSONBestEffort(ctx, kvKey, &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			winner = strings.TrimSpace(persisted.Value)
		}
	}
	cacheKey := idRemapCacheKey(scopeHash, kind, rawID)
	isolationMu.Lock()
	if existing, ok := idRemaps.Get(cacheKey); ok && existing != "" {
		winner = existing
	} else {
		lruSet(idRemaps, cacheKey, winner)
	}
	isolationMu.Unlock()
	ClaimIDOwner(kind, winner, scopeHash)
	return winner
}

// ExtractConversationIDs reads cascade_id, root_cascade_id and sessionId from
// a relayed v1internal or v1alpha body without mutating it.
func ExtractConversationIDs(body []byte) (cascadeID, rootCascadeID, sessionID string) {
	if len(body) == 0 || !ojson.ValidBytes(body) {
		return "", "", ""
	}
	firstString := func(paths ...string) string {
		for _, p := range paths {
			if v := ojson.GetBytesNoCopy(body, p); v.Type == ojson.String {
				if s := strings.TrimSpace(v.Str); s != "" {
					return strings.Clone(s)
				}
			}
		}
		return ""
	}
	cascadeID = firstString("request.labels.cascade_id", "labels.cascade_id")
	rootCascadeID = firstString("request.labels.root_cascade_id", "labels.root_cascade_id")
	sessionID = firstString("request.sessionId", "sessionId")
	if cascadeID == "" {
		if reqID := firstString("requestId"); reqID != "" {
			parts := strings.Split(reqID, "/")
			if len(parts) == 5 && strings.TrimSpace(parts[1]) != "" {
				cascadeID = strings.TrimSpace(parts[1])
			}
		}
	}
	return cascadeID, rootCascadeID, sessionID
}

// RecordSessionBinding persists the active credential binding for a relayed
// session identity so proxy restarts keep active agy sessions on the same
// credential.
func RecordSessionBinding(sessionKey, authID string) {
	sessionKey = strings.TrimSpace(sessionKey)
	authID = strings.TrimSpace(authID)
	if sessionKey == "" || authID == "" {
		return
	}
	isolationMu.Lock()
	if existing, ok := sessionBindings.Get(sessionKey); ok && existing == authID {
		isolationMu.Unlock()
		return
	}
	lruSet(sessionBindings, sessionKey, authID)
	isolationMu.Unlock()
	kvstore.KVSetJSONBestEffort(context.Background(), sessionBindingKVPrefix+kvstore.HashKeyPart(sessionKey), persistedStringValue{Value: authID}, relayIsolationTTL)
}

// LookupSessionBinding returns the persisted active credential for sessionKey,
// or "".
func LookupSessionBinding(sessionKey string) string {
	sessionKey = strings.TrimSpace(sessionKey)
	if sessionKey == "" {
		return ""
	}
	isolationMu.Lock()
	if authID, ok := sessionBindings.Get(sessionKey); ok {
		isolationMu.Unlock()
		return authID
	}
	isolationMu.Unlock()
	var persisted persistedStringValue
	if _, found := kvstore.KVGetJSONBestEffort(context.Background(), sessionBindingKVPrefix+kvstore.HashKeyPart(sessionKey), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
		authID := strings.TrimSpace(persisted.Value)
		isolationMu.Lock()
		lruSet(sessionBindings, sessionKey, authID)
		isolationMu.Unlock()
		return authID
	}
	return ""
}

// RecordConversationBindingIDs persists the active credential for pre-extracted
// conversation IDs so callers that already dropped the request body can still
// keep resumed threads bound to the same healthy account.
func RecordConversationBindingIDs(cascadeID, rootCascadeID, sessionID, authID string) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	cascadeID = strings.TrimSpace(cascadeID)
	rootCascadeID = strings.TrimSpace(rootCascadeID)
	sessionID = strings.TrimSpace(sessionID)
	for _, key := range conversationBindingKeys(cascadeID, rootCascadeID, sessionID) {
		isolationMu.Lock()
		existing, ok := convBindings.Get(key)
		if !ok || existing != authID {
			lruSet(convBindings, key, authID)
			isolationMu.Unlock()
			kvstore.KVSetJSONBestEffort(context.Background(), convBindingKVPrefix+kvstore.HashKeyPart(key), persistedStringValue{Value: authID}, relayIsolationTTL)
		} else {
			isolationMu.Unlock()
		}
	}
}

// RecordConversationBinding persists the active credential for the
// conversation IDs in body so a restarted agy process resuming a thread lands
// back on the same healthy account.
func RecordConversationBinding(body []byte, authID string) {
	if strings.TrimSpace(authID) == "" || len(body) == 0 {
		return
	}
	cascadeID, rootCascadeID, sessionID := ExtractConversationIDs(body)
	RecordConversationBindingIDs(cascadeID, rootCascadeID, sessionID, authID)
}

// LookupConversationBinding returns the persisted active credential for the
// conversation carried by body, or "".
func LookupConversationBinding(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	cascadeID, rootCascadeID, sessionID := ExtractConversationIDs(body)
	return lookupConversationBindingKeys(conversationBindingKeys(cascadeID, rootCascadeID, sessionID))
}

// LookupConversationBindingByID returns the persisted active credential for a
// cascade, root cascade, or session ID, or "".
func LookupConversationBindingByID(conversationID string) string {
	id := strings.TrimSpace(conversationID)
	if id == "" {
		return ""
	}
	return lookupConversationBindingKeys([]string{"cascade:" + id, "root:" + id, "session:" + id})
}

func lookupConversationBindingKeys(keys []string) string {
	for _, key := range keys {
		isolationMu.Lock()
		if authID, ok := convBindings.Get(key); ok && authID != "" {
			isolationMu.Unlock()
			return authID
		}
		isolationMu.Unlock()
		var persisted persistedStringValue
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), convBindingKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			authID := strings.TrimSpace(persisted.Value)
			isolationMu.Lock()
			lruSet(convBindings, key, authID)
			isolationMu.Unlock()
			return authID
		}
	}
	return ""
}

func conversationBindingKeys(cascadeID, rootCascadeID, sessionID string) []string {
	keys := make([]string, 0, 3)
	if cascadeID != "" {
		keys = append(keys, "cascade:"+cascadeID)
	}
	if rootCascadeID != "" && rootCascadeID != cascadeID {
		keys = append(keys, "root:"+rootCascadeID)
	}
	if len(keys) == 0 && sessionID != "" {
		keys = append(keys, "session:"+sessionID)
	}
	return keys
}

// RecordSuspendedSessionIDs writes durable tombstones linking sessionKey and
// pre-extracted conversation IDs to a terminally suspended credential.
func RecordSuspendedSessionIDs(sessionKey, cascadeID, rootCascadeID, sessionID, authID string) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	for _, key := range suspendedTombstoneKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID) {
		isolationMu.Lock()
		lruSet(suspendedBindings, key, authID)
		isolationMu.Unlock()
		kvstore.KVSetJSONBestEffort(context.Background(), suspendedSessionKVPrefix+kvstore.HashKeyPart(key), persistedStringValue{Value: authID}, relayIsolationTTL)
	}
}

// RecordSuspendedSession writes durable tombstones linking sessionKey and the
// request's conversation IDs to a terminally suspended credential so neither a
// proxy restart nor a new agy process resuming the conversation can move it to
// a healthy account.
func RecordSuspendedSession(sessionKey string, body []byte, authID string) {
	if strings.TrimSpace(authID) == "" {
		return
	}
	var cascadeID, rootCascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, rootCascadeID, sessionID = ExtractConversationIDs(body)
	}
	RecordSuspendedSessionIDs(sessionKey, cascadeID, rootCascadeID, sessionID, authID)
}

// LookupSuspendedAuths returns the distinct credential IDs that have a ban
// tombstone matching sessionKey or the conversation IDs in body. Callers verify
// whether each returned credential is still terminally suspended.
func LookupSuspendedAuths(sessionKey string, body []byte) []string {
	keys := suspendedTombstoneKeys(sessionKey, body)
	if len(keys) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{}, len(keys))
	add := func(authID string) {
		if authID == "" {
			return
		}
		if _, ok := seen[authID]; ok {
			return
		}
		seen[authID] = struct{}{}
		out = append(out, authID)
	}
	for _, key := range keys {
		isolationMu.Lock()
		authID, ok := suspendedBindings.Get(key)
		isolationMu.Unlock()
		if ok && authID != "" {
			add(authID)
			continue
		}
		var persisted persistedStringValue
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), suspendedSessionKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			authID = strings.TrimSpace(persisted.Value)
			isolationMu.Lock()
			lruSet(suspendedBindings, key, authID)
			isolationMu.Unlock()
			add(authID)
		}
	}
	return out
}

// LookupSuspendedAuthIDsBySessionOrID inspects terminal-ban tombstones using
// an optional bound session key and/or raw conversation/cascade/session ID.
func LookupSuspendedAuthIDsBySessionOrID(sessionKey, rawID string) []string {
	keys := make([]string, 0, 4)
	if sk := strings.TrimSpace(sessionKey); sk != "" {
		keys = append(keys, "session_key:"+sk)
	}
	if rid := strings.TrimSpace(rawID); rid != "" {
		keys = append(keys, "cascade:"+rid, "root:"+rid, "session:"+rid)
	}
	if len(keys) == 0 {
		return nil
	}
	out := make([]string, 0, 2)
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || slices.Contains(out, id) {
			return
		}
		out = append(out, id)
	}
	for _, key := range keys {
		isolationMu.Lock()
		authID, ok := suspendedBindings.Get(key)
		isolationMu.Unlock()
		if ok && authID != "" {
			add(authID)
			continue
		}
		var persisted persistedStringValue
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), suspendedSessionKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			authID = strings.TrimSpace(persisted.Value)
			isolationMu.Lock()
			lruSet(suspendedBindings, key, authID)
			isolationMu.Unlock()
			add(authID)
		}
	}
	return out
}

func suspendedTombstoneKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID string) []string {
	keys := make([]string, 0, 4)
	if sk := strings.TrimSpace(sessionKey); sk != "" {
		keys = append(keys, "session_key:"+sk)
	}
	cascadeID = strings.TrimSpace(cascadeID)
	rootCascadeID = strings.TrimSpace(rootCascadeID)
	sessionID = strings.TrimSpace(sessionID)
	if cascadeID != "" {
		keys = append(keys, "cascade:"+cascadeID)
	}
	if rootCascadeID != "" && rootCascadeID != cascadeID {
		keys = append(keys, "root:"+rootCascadeID)
	}
	if sessionID != "" {
		keys = append(keys, "session:"+sessionID)
	}
	return keys
}

func suspendedTombstoneKeys(sessionKey string, body []byte) []string {
	var cascadeID, rootCascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, rootCascadeID, sessionID = ExtractConversationIDs(body)
	}
	return suspendedTombstoneKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID)
}

type persistedSwitchoverGate struct {
	FromAuthID  string `json:"from_auth_id"`
	ReadyAtUnix int64  `json:"ready_at_unix"`
}

const switchoverGateStaleAge = 24 * time.Hour

// CeilTimeToSecond rounds t up to a whole UTC second so RFC3339 timestamps,
// switchover gates, and recovery tickets agree to the exact second.
func CeilTimeToSecond(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	u := t.UTC()
	truncated := u.Truncate(time.Second)
	if u.After(truncated) {
		return truncated.Add(time.Second)
	}
	return truncated
}

func switchoverGateKeysFromIDs(sessionKey, cascadeID, sessionID string) []string {
	keys := make([]string, 0, 3)
	if sk := strings.TrimSpace(sessionKey); sk != "" {
		keys = append(keys, "session_key:"+sk)
	}
	cascadeID = strings.TrimSpace(cascadeID)
	sessionID = strings.TrimSpace(sessionID)
	if cascadeID != "" {
		keys = append(keys, "cascade:"+cascadeID)
	} else if len(keys) == 0 && sessionID != "" {
		keys = append(keys, "session:"+sessionID)
	}
	return keys
}

func switchoverGateKeys(sessionKey string, body []byte) []string {
	var cascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, _, sessionID = ExtractConversationIDs(body)
	}
	return switchoverGateKeysFromIDs(sessionKey, cascadeID, sessionID)
}

// LookupSwitchoverGate returns the stored switchover deadline for (sessionKey,
// body) when leaving fromAuthID, or (zero, false) if none exists.
func LookupSwitchoverGate(sessionKey string, body []byte, fromAuthID string) (time.Time, bool) {
	fromAuthID = strings.TrimSpace(fromAuthID)
	if fromAuthID == "" {
		return time.Time{}, false
	}
	keys := switchoverGateKeys(sessionKey, body)
	if len(keys) == 0 {
		return time.Time{}, false
	}
	for _, key := range keys {
		isolationMu.Lock()
		raw, ok := switchoverGates.Get(key)
		isolationMu.Unlock()
		if ok && raw != "" {
			var gate persistedSwitchoverGate
			if err := json.Unmarshal([]byte(raw), &gate); err == nil && gate.FromAuthID == fromAuthID && gate.ReadyAtUnix > 0 {
				return time.Unix(gate.ReadyAtUnix, 0).UTC(), true
			}
		}
		var persisted persistedSwitchoverGate
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), switchoverGateKVPrefix+kvstore.HashKeyPart(key), &persisted); found && persisted.FromAuthID == fromAuthID && persisted.ReadyAtUnix > 0 {
			if encoded, err := json.Marshal(persisted); err == nil {
				isolationMu.Lock()
				lruSet(switchoverGates, key, string(encoded))
				isolationMu.Unlock()
			}
			return time.Unix(persisted.ReadyAtUnix, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// LookupSwitchoverGateBySessionOrID looks up an active switchover deadline for
// leaving fromAuthID using an optional bound session key and/or raw session/cascade ID.
func LookupSwitchoverGateBySessionOrID(sessionKey, rawID, fromAuthID string) (time.Time, bool) {
	fromAuthID = strings.TrimSpace(fromAuthID)
	if fromAuthID == "" {
		return time.Time{}, false
	}
	keys := make([]string, 0, 3)
	if sk := strings.TrimSpace(sessionKey); sk != "" {
		keys = append(keys, "session_key:"+sk)
	}
	if rid := strings.TrimSpace(rawID); rid != "" {
		keys = append(keys, "cascade:"+rid, "session:"+rid)
	}
	for _, key := range keys {
		isolationMu.Lock()
		raw, ok := switchoverGates.Get(key)
		isolationMu.Unlock()
		if ok && raw != "" {
			var gate persistedSwitchoverGate
			if err := json.Unmarshal([]byte(raw), &gate); err == nil && gate.FromAuthID == fromAuthID && gate.ReadyAtUnix > 0 {
				return time.Unix(gate.ReadyAtUnix, 0).UTC(), true
			}
		}
		var persisted persistedSwitchoverGate
		if _, found := kvstore.KVGetJSONBestEffort(context.Background(), switchoverGateKVPrefix+kvstore.HashKeyPart(key), &persisted); found && persisted.FromAuthID == fromAuthID && persisted.ReadyAtUnix > 0 {
			if encoded, err := json.Marshal(persisted); err == nil {
				isolationMu.Lock()
				lruSet(switchoverGates, key, string(encoded))
				isolationMu.Unlock()
			}
			return time.Unix(persisted.ReadyAtUnix, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// ClearSwitchoverGatesForAuth clears in-memory switchover gates waiting to
// leave fromAuthID when fromAuthID recovers early.
func ClearSwitchoverGatesForAuth(fromAuthID string) {
	fromAuthID = strings.TrimSpace(fromAuthID)
	if fromAuthID == "" {
		return
	}
	var kvKeys []string
	isolationMu.Lock()
	var toDelete []string
	for key, elem := range switchoverGates.entries {
		raw := elem.Value.(stringLRUEntry).value
		var gate persistedSwitchoverGate
		if err := json.Unmarshal([]byte(raw), &gate); err == nil && gate.FromAuthID == fromAuthID {
			toDelete = append(toDelete, key)
			kvKeys = append(kvKeys, switchoverGateKVPrefix+kvstore.HashKeyPart(key))
		}
	}
	for _, key := range toDelete {
		switchoverGates.Delete(key)
	}
	isolationMu.Unlock()
	if len(kvKeys) > 0 {
		kvstore.KVDelBestEffort(context.Background(), kvKeys...)
		notifyAvailabilityChange()
	}
}

// EnsureSwitchoverGate returns an existing non-stale switchover deadline for
// leaving fromAuthID (never pushing an existing deadline backwards), or records
// a new deadline at CeilTimeToSecond(anchor+cooldown). When anchor+cooldown has
// already elapsed by now, it returns the elapsed deadline without persisting a
// new gate so idle sessions switch immediately.
func EnsureSwitchoverGate(sessionKey string, body []byte, fromAuthID string, now, anchor time.Time, cooldown time.Duration) time.Time {
	fromAuthID = strings.TrimSpace(fromAuthID)
	if fromAuthID == "" || cooldown <= 0 {
		return now
	}
	if existing, ok := LookupSwitchoverGate(sessionKey, body, fromAuthID); ok {
		if now.Sub(existing) < switchoverGateStaleAge {
			return existing
		}
	}
	if anchor.IsZero() || anchor.After(now) {
		anchor = now
	}
	readyAt := CeilTimeToSecond(anchor.Add(cooldown))
	if !readyAt.After(now) {
		return readyAt
	}
	keys := switchoverGateKeys(sessionKey, body)
	if len(keys) == 0 {
		return readyAt
	}
	gate := persistedSwitchoverGate{
		FromAuthID:  fromAuthID,
		ReadyAtUnix: readyAt.Unix(),
	}
	encoded, errMarshal := json.Marshal(gate)
	if errMarshal != nil {
		return readyAt
	}
	ttl := cooldown + time.Hour
	if ttl < switchoverGateStaleAge {
		ttl = switchoverGateStaleAge
	}
	ctx := context.Background()
	for _, key := range keys {
		isolationMu.Lock()
		lruSet(switchoverGates, key, string(encoded))
		isolationMu.Unlock()
		kvstore.KVSetJSONBestEffort(ctx, switchoverGateKVPrefix+kvstore.HashKeyPart(key), gate, ttl)
	}
	notifyAvailabilityChange()
	return readyAt
}

// ClearSwitchoverGateIDs removes any active or elapsed switchover gate for
// pre-extracted (sessionKey, cascadeID, sessionID).
func ClearSwitchoverGateIDs(sessionKey, cascadeID, sessionID string) {
	keys := switchoverGateKeysFromIDs(sessionKey, cascadeID, sessionID)
	if len(keys) == 0 {
		return
	}
	kvKeys := make([]string, 0, len(keys))
	deletedMem := false
	isolationMu.Lock()
	for _, key := range keys {
		if _, exists := switchoverGates.Get(key); exists {
			switchoverGates.Delete(key)
			deletedMem = true
		}
		kvKeys = append(kvKeys, switchoverGateKVPrefix+kvstore.HashKeyPart(key))
	}
	isolationMu.Unlock()
	kvMode, deletedKV, errDel := kvstore.KVDelRequired(context.Background(), kvKeys...)
	if errDel != nil {
		log.Warnf("antigravity relay: clear switchover gate failed: %v", errDel)
	}
	if deletedMem || (kvMode && deletedKV > 0) {
		notifyAvailabilityChange()
	}
}

// ClearSwitchoverGate removes any active or elapsed switchover gate for
// (sessionKey, body), for example after a session succeeds on a credential.
func ClearSwitchoverGate(sessionKey string, body []byte) {
	var cascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, _, sessionID = ExtractConversationIDs(body)
	}
	ClearSwitchoverGateIDs(sessionKey, cascadeID, sessionID)
}

type persistedGenerateBinding struct {
	Value            string `json:"value"`
	LastGenerateUnix int64  `json:"last_generate_unix,omitempty"`
}

const generateBindingKVBucketSeconds = 30

func decodeGenerateBinding(raw string) (persistedGenerateBinding, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return persistedGenerateBinding{}, false
	}
	if strings.HasPrefix(raw, "{") {
		var parsed persistedGenerateBinding
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil && strings.TrimSpace(parsed.Value) != "" {
			parsed.Value = strings.TrimSpace(parsed.Value)
			return parsed, true
		}
		return persistedGenerateBinding{}, false
	}
	return persistedGenerateBinding{Value: raw}, true
}

func generateBindingKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID string, includeRoot bool) []string {
	keys := make([]string, 0, 4)
	if sk := strings.TrimSpace(sessionKey); sk != "" {
		keys = append(keys, "session_key:"+sk)
	}
	cascadeID = strings.TrimSpace(cascadeID)
	rootCascadeID = strings.TrimSpace(rootCascadeID)
	sessionID = strings.TrimSpace(sessionID)
	if cascadeID != "" {
		keys = append(keys, "cascade:"+cascadeID)
	}
	if includeRoot && rootCascadeID != "" && rootCascadeID != cascadeID {
		keys = append(keys, "cascade:"+rootCascadeID)
	}
	if cascadeID == "" && sessionID != "" {
		keys = append(keys, "session:"+sessionID)
	}
	return keys
}

func generateBindingKeys(sessionKey string, body []byte, includeRoot bool) []string {
	var cascadeID, rootCascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, rootCascadeID, sessionID = ExtractConversationIDs(body)
	}
	return generateBindingKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID, includeRoot)
}

// RecordGenerateBindingIDs records that a generate call identified by
// pre-extracted (sessionKey, cascadeID, rootCascadeID, sessionID) completed on
// authID at time at.
func RecordGenerateBindingIDs(sessionKey, cascadeID, rootCascadeID, sessionID, authID string, at time.Time) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	keys := generateBindingKeysFromIDs(sessionKey, cascadeID, rootCascadeID, sessionID, false)
	if len(keys) == 0 {
		return
	}
	if at.IsZero() {
		at = currentIsolationNow().UTC()
	}
	atUnix := at.UTC().Unix()
	record := persistedGenerateBinding{
		Value:            authID,
		LastGenerateUnix: atUnix,
	}
	encoded, errMarshal := json.Marshal(record)
	if errMarshal != nil {
		return
	}
	encodedStr := string(encoded)
	ctx := context.Background()
	for _, key := range keys {
		persistKV := false
		isolationMu.Lock()
		rawExisting, ok := generateBindings.Get(key)
		existing, okParsed := decodeGenerateBinding(rawExisting)
		if !ok || !okParsed || existing.Value != authID {
			lruSet(generateBindings, key, encodedStr)
			persistKV = true
		} else if atUnix > existing.LastGenerateUnix {
			lruSet(generateBindings, key, encodedStr)
			if existing.LastGenerateUnix == 0 || atUnix/generateBindingKVBucketSeconds != existing.LastGenerateUnix/generateBindingKVBucketSeconds {
				persistKV = true
			}
		}
		isolationMu.Unlock()
		if persistKV {
			kvstore.KVSetJSONBestEffort(ctx, generateBindingKVPrefix+kvstore.HashKeyPart(key), record, relayIsolationTTL)
		}
	}
}

// RecordGenerateBinding records that (sessionKey, body) completed a generate
// call on authID at time at. Switchover cooldown only pauses sessions that
// generated on the exhausted account within the cooldown window; brand-new
// sessions and threads already idle longer than the cooldown fail over
// immediately.
func RecordGenerateBinding(sessionKey string, body []byte, authID string, at time.Time) {
	if strings.TrimSpace(authID) == "" {
		return
	}
	var cascadeID, rootCascadeID, sessionID string
	if len(body) > 0 {
		cascadeID, rootCascadeID, sessionID = ExtractConversationIDs(body)
	}
	RecordGenerateBindingIDs(sessionKey, cascadeID, rootCascadeID, sessionID, authID, at)
}

// LookupGenerateBinding reports whether (sessionKey, body) previously completed
// a generate call on authID and returns the most recent recorded generate
// timestamp (or zero for legacy records stored before timestamps were added).
func LookupGenerateBinding(sessionKey string, body []byte, authID string) (time.Time, bool) {
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return time.Time{}, false
	}
	keys := generateBindingKeys(sessionKey, body, false)
	if len(keys) == 0 {
		return time.Time{}, false
	}
	ctx := context.Background()
	var (
		matched bool
		latest  time.Time
	)
	recordMatch := func(b persistedGenerateBinding) {
		if b.Value != authID {
			return
		}
		matched = true
		if b.LastGenerateUnix > 0 {
			ts := time.Unix(b.LastGenerateUnix, 0).UTC()
			if ts.After(latest) {
				latest = ts
			}
		}
	}
	for _, key := range keys {
		isolationMu.Lock()
		stored, ok := generateBindings.Get(key)
		isolationMu.Unlock()
		if ok {
			if parsed, okParsed := decodeGenerateBinding(stored); okParsed {
				recordMatch(parsed)
				continue
			}
		}
		var persisted persistedGenerateBinding
		if _, found := kvstore.KVGetJSONBestEffort(ctx, generateBindingKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			persisted.Value = strings.TrimSpace(persisted.Value)
			if encoded, err := json.Marshal(persisted); err == nil {
				isolationMu.Lock()
				lruSet(generateBindings, key, string(encoded))
				isolationMu.Unlock()
			}
			recordMatch(persisted)
		}
	}
	return latest, matched
}

// LookupLatestGenerateBinding scans session_key, cascade_id, root_cascade_id,
// and (when cascade_id is empty) sessionId in the in-memory generateBindings
// LRU first, falling back to KV on cold miss and populating the LRU on hit.
// It never writes to KV and returns the matching entry with the largest
// non-zero LastGenerateUnix.
func LookupLatestGenerateBinding(sessionKey string, body []byte) (authID string, lastGenerateAt time.Time, ok bool) {
	keys := generateBindingKeys(sessionKey, body, true)
	if len(keys) == 0 {
		return "", time.Time{}, false
	}
	ctx := context.Background()
	var (
		bestAuthID string
		bestUnix   int64
	)
	consider := func(b persistedGenerateBinding) {
		if b.Value == "" || b.LastGenerateUnix <= 0 {
			return
		}
		if b.LastGenerateUnix > bestUnix {
			bestUnix = b.LastGenerateUnix
			bestAuthID = b.Value
		}
	}
	for _, key := range keys {
		isolationMu.Lock()
		stored, memHit := generateBindings.Get(key)
		isolationMu.Unlock()
		if memHit {
			if parsed, okParsed := decodeGenerateBinding(stored); okParsed {
				consider(parsed)
				continue
			}
		}
		var persisted persistedGenerateBinding
		if _, found := kvstore.KVGetJSONBestEffort(ctx, generateBindingKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			persisted.Value = strings.TrimSpace(persisted.Value)
			if encoded, err := json.Marshal(persisted); err == nil {
				isolationMu.Lock()
				lruSet(generateBindings, key, string(encoded))
				isolationMu.Unlock()
			}
			consider(persisted)
		}
	}
	if bestUnix == 0 || bestAuthID == "" {
		return "", time.Time{}, false
	}
	return bestAuthID, time.Unix(bestUnix, 0).UTC(), true
}

// HasGenerateBinding reports whether (sessionKey, body) previously completed a
// generate call on authID.
func HasGenerateBinding(sessionKey string, body []byte, authID string) bool {
	_, ok := LookupGenerateBinding(sessionKey, body, authID)
	return ok
}

// HasAnyGenerateBinding reports whether (sessionKey, body) has previously
// completed a generate call on any credential.
func HasAnyGenerateBinding(sessionKey string, body []byte) bool {
	keys := generateBindingKeys(sessionKey, body, false)
	if len(keys) == 0 {
		return false
	}
	ctx := context.Background()
	for _, key := range keys {
		isolationMu.Lock()
		stored, ok := generateBindings.Get(key)
		isolationMu.Unlock()
		if ok {
			if parsed, okParsed := decodeGenerateBinding(stored); okParsed && parsed.Value != "" {
				return true
			}
		}
		var persisted persistedGenerateBinding
		if _, found := kvstore.KVGetJSONBestEffort(ctx, generateBindingKVPrefix+kvstore.HashKeyPart(key), &persisted); found && strings.TrimSpace(persisted.Value) != "" {
			persisted.Value = strings.TrimSpace(persisted.Value)
			if encoded, err := json.Marshal(persisted); err == nil {
				isolationMu.Lock()
				lruSet(generateBindings, key, string(encoded))
				isolationMu.Unlock()
			}
			return true
		}
	}
	return false
}
