package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkhandoff "github.com/router-for-me/CLIProxyAPI/v8/sdk/handoff"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// After a binary handoff the old process is dead to decisions: it picks no
// credential, refreshes no token and writes nothing. Results of the requests
// it is still finishing go to the new process, which owns all state.

func init() {
	handoff.AddCapability(sdkhandoff.KindStateAffinity)
	handoff.AddCapability(sdkhandoff.KindStateCooldown)
	handoff.AddCapability(sdkhandoff.KindEventResult)
}

// handoffFrozen is the guard at every decision point.
func handoffFrozen(ctx context.Context) error {
	if handoff.Frozen() {
		return handoff.NoteFrozen(ctx)
	}
	return nil
}

// FreezeForHandoff stops every background owner and every write. Requests
// already running keep their in-memory state and finish. The returned thaw
// undoes it if the new process fails before taking over.
func (m *Manager) FreezeForHandoff() (thaw func(ctx context.Context, refreshInterval time.Duration)) {
	if m == nil {
		return func(context.Context, time.Duration) {}
	}
	m.mu.RLock()
	store, cooldownStore := m.store, m.cooldownStore
	m.mu.RUnlock()
	m.StopAutoRefresh()
	m.StopUsageGuard()
	m.CloseAvailabilityWatchers()
	m.SetStore(nil)
	m.SetCooldownStateStore(nil)
	return func(ctx context.Context, refreshInterval time.Duration) {
		m.SetStore(store)
		m.SetCooldownStateStore(cooldownStore)
		m.StartAutoRefresh(ctx, refreshInterval)
		m.StartUsageGuard(ctx)
	}
}

// handoffResult is the serialisable part of a Result.
type handoffResult struct {
	AuthID               string         `json:"auth_id"`
	Provider             string         `json:"provider,omitempty"`
	Model                string         `json:"model,omitempty"`
	RouteModel           string         `json:"route_model,omitempty"`
	Success              bool           `json:"success"`
	RetryAfter           *time.Duration `json:"retry_after,omitempty"`
	CredentialScope      bool           `json:"credential_scope,omitempty"`
	Error                *Error         `json:"error,omitempty"`
	SkipQuotaObservation bool           `json:"skip_quota_observation,omitempty"`
	Stream               bool           `json:"stream,omitempty"`
	Alt                  string         `json:"alt,omitempty"`
	Headers              http.Header    `json:"headers,omitempty"`
	Query                url.Values     `json:"query,omitempty"`
	SourceFormat         string         `json:"source_format,omitempty"`
	ResponseFormat       string         `json:"response_format,omitempty"`
	Metadata             map[string]any `json:"metadata,omitempty"`
}

// forwardHandoffResult sends a result produced after the handoff to the new
// process. It reports whether the result was taken.
func forwardHandoffResult(result Result) bool {
	if !handoff.Frozen() {
		return false
	}
	// Never forward a synthetic handoff freeze error as an upstream failure;
	// doing so would cool down a healthy credential in the new process.
	if !result.Success && result.Error != nil && strings.Contains(result.Error.Message, handoff.ErrFrozen.Error()) {
		return true
	}
	forwarded := handoffResult{
		AuthID: result.AuthID, Provider: result.Provider, Model: result.Model, RouteModel: result.RouteModel,
		Success: result.Success, RetryAfter: result.RetryAfter, CredentialScope: result.CredentialScope,
		Error: result.Error, SkipQuotaObservation: result.SkipQuotaObservation,
		Stream: result.Options.Stream, Alt: result.Options.Alt, Headers: result.Options.Headers,
		Query: result.Options.Query, SourceFormat: string(result.Options.SourceFormat),
		ResponseFormat: string(result.Options.ResponseFormat),
	}
	for key, value := range result.Options.Metadata {
		if _, errMarshal := json.Marshal(value); errMarshal == nil {
			if forwarded.Metadata == nil {
				forwarded.Metadata = make(map[string]any)
			}
			forwarded.Metadata[key] = value
		}
	}
	return handoff.Forward(sdkhandoff.KindEventResult, forwarded)
}

// ApplyHandoffResult records a result the old process forwarded.
func (m *Manager) ApplyHandoffResult(ctx context.Context, data json.RawMessage) error {
	var forwarded handoffResult
	if errDecode := json.Unmarshal(data, &forwarded); errDecode != nil {
		return errDecode
	}
	// Ignore synthetic handoff freeze errors forwarded by an older binary so
	// they never cool down healthy credentials in the new process.
	if !forwarded.Success && forwarded.Error != nil && strings.Contains(forwarded.Error.Message, handoff.ErrFrozen.Error()) {
		return nil
	}
	// Ignore generic Cloud Code 404 ("Requested entity was not found.")
	// failures forwarded by an older binary during handoff drain so they cannot
	// trigger a 12-hour model cooldown in the new process.
	if !forwarded.Success && forwarded.Error != nil &&
		forwarded.Error.Code != ErrorCodeForceCooldown &&
		isAntigravityProvider(forwarded.Provider) &&
		antigravity.IsAntigravityTransientNotFoundError(statusCodeFromResult(forwarded.Error), []byte(forwarded.Error.Message)) {
		return nil
	}
	m.MarkResult(ctx, Result{
		AuthID: forwarded.AuthID, Provider: forwarded.Provider, Model: forwarded.Model,
		RouteModel: forwarded.RouteModel, Success: forwarded.Success, RetryAfter: forwarded.RetryAfter,
		CredentialScope: forwarded.CredentialScope, Error: forwarded.Error,
		SkipQuotaObservation: forwarded.SkipQuotaObservation,
		Options: cliproxyexecutor.Options{
			Stream: forwarded.Stream, Alt: forwarded.Alt, Headers: forwarded.Headers, Query: forwarded.Query,
			SourceFormat:   sdktranslator.Format(forwarded.SourceFormat),
			ResponseFormat: sdktranslator.Format(forwarded.ResponseFormat),
			Metadata:       forwarded.Metadata,
		},
	})
	return nil
}

// HandoffAffinityGroup is one session-affinity binding (state.affinity.v1).
type HandoffAffinityGroup struct {
	AuthID          string    `json:"auth_id"`
	Aliases         []string  `json:"aliases"`
	ExpiresAt       time.Time `json:"expires_at"`
	CreatedAt       time.Time `json:"created_at,omitempty"`
	LastGenerateAt  time.Time `json:"last_generate_at,omitempty"`
	BindingSession  string    `json:"binding_session,omitempty"`
	BindingProvider string    `json:"binding_provider,omitempty"`
	BindingSequence uint64    `json:"binding_sequence,omitempty"`
	// BindingAliasSessions and CrossAccount mirror sessionBinding.aliasSessionIDs
	// and sessionEntry.crossAccount.
	BindingAliasSessions []string `json:"binding_alias_sessions,omitempty"`
	CrossAccount         bool     `json:"cross_account,omitempty"`
}

func (m *Manager) sessionAffinityCache() *SessionCache {
	if selector, ok := m.Selector().(*SessionAffinitySelector); ok && selector != nil {
		return selector.cache
	}
	return nil
}

// ExportHandoffAffinity returns the live session bindings, oldest first.
func (m *Manager) ExportHandoffAffinity() []HandoffAffinityGroup {
	cache := m.sessionAffinityCache()
	if cache == nil {
		return nil
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if cache.evictionOrder == nil {
		return nil
	}
	now := cache.now()
	var groups []HandoffAffinityGroup
	for element := cache.evictionOrder.Front(); element != nil; element = element.Next() {
		primaryKey, _ := element.Value.(string)
		entry, ok := cache.groups[primaryKey]
		if !ok || !now.Before(entry.expiresAt) {
			continue
		}
		groups = append(groups, HandoffAffinityGroup{
			AuthID: entry.authID, Aliases: append([]string(nil), entry.aliases...), ExpiresAt: entry.expiresAt,
			CreatedAt: entry.createdAt, LastGenerateAt: entry.lastGenerateAt,
			BindingSession: entry.binding.sessionID, BindingProvider: entry.binding.provider,
			BindingSequence: entry.binding.sequence, BindingAliasSessions: append([]string(nil), entry.binding.aliasSessionIDs...),
			CrossAccount: entry.crossAccount,
		})
	}
	return groups
}

// ImportHandoffAffinity restores bindings exported by the old process.
func (m *Manager) ImportHandoffAffinity(groups []HandoffAffinityGroup) {
	cache := m.sessionAffinityCache()
	if cache == nil {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.ensureInitializedLocked()
	now := cache.now()
	for _, group := range groups {
		if group.AuthID == "" || len(group.Aliases) == 0 || !now.Before(group.ExpiresAt) {
			continue
		}
		binding := sessionBinding{sessionID: group.BindingSession, aliasSessionIDs: append([]string(nil), group.BindingAliasSessions...), provider: group.BindingProvider, sequence: group.BindingSequence}
		var previous []sessionEntry
		for _, alias := range group.Aliases {
			if entry, ok := cache.entries[alias]; ok {
				previous = append(previous, entry)
			}
		}
		createdAt := group.CreatedAt
		if createdAt.IsZero() {
			createdAt = group.ExpiresAt.Add(-cache.ttl)
		}
		cache.replaceAliasGroupsWithTimestampsLocked(group.AuthID, group.ExpiresAt, createdAt, group.LastGenerateAt, group.Aliases, binding, group.CrossAccount, previous...)
		if group.BindingSequence > cache.bindingSequence {
			cache.bindingSequence = group.BindingSequence
		}
	}
}

// ExportHandoffCooldown returns the runtime cooldown state of every auth.
func (m *Manager) ExportHandoffCooldown() []CooldownStateRecord {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	var records []CooldownStateRecord
	for _, auth := range m.auths {
		records = append(records, m.cooldownStateRecordsForAuthLocked(auth, now)...)
	}
	return records
}

// ImportHandoffCooldown applies cooldown state from the old process, the same
// way a restart restores it from disk.
func (m *Manager) ImportHandoffCooldown(ctx context.Context, records []CooldownStateRecord) error {
	if m == nil || len(records) == 0 {
		return nil
	}
	m.mu.Lock()
	configured := m.cooldownStore
	m.cooldownStore = handoffCooldownRecords(records)
	m.mu.Unlock()
	errRestore := m.RestoreCooldownStates(ctx)
	m.mu.Lock()
	m.cooldownStore = configured
	m.mu.Unlock()
	return errRestore
}

// handoffCooldownRecords is a read-only CooldownStateStore over records.
type handoffCooldownRecords []CooldownStateRecord

func (r handoffCooldownRecords) Load(context.Context) ([]CooldownStateRecord, error) {
	return append([]CooldownStateRecord(nil), r...), nil
}

func (handoffCooldownRecords) Save(context.Context, []CooldownStateRecord) error { return nil }
