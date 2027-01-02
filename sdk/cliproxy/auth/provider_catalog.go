package auth

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// ProviderModelSummary summarizes one model across all enabled credentials of a
// single provider, without issuing any upstream provider request.
type ProviderModelSummary struct {
	ID                    string     `json:"id"`
	DisplayName           string     `json:"display_name,omitempty"`
	Bucket                string     `json:"bucket,omitempty"`
	Available             bool       `json:"available"`
	RetryAt               *time.Time `json:"retry_at,omitempty"`
	SupportingCredentials int        `json:"supporting_credentials"`
	AvailableCredentials  int        `json:"available_credentials"`
	Tiers                 []string   `json:"tiers"`
	FreeTierSupported     bool       `json:"free_tier_supported"`
}

// ProviderModelCatalog is the aggregated union of models supported across all
// enabled credentials of one provider.
type ProviderModelCatalog struct {
	Provider           string                 `json:"provider"`
	ObservedAt         time.Time              `json:"observed_at"`
	CredentialsTotal   int                    `json:"credentials_total"`
	CredentialsEnabled int                    `json:"credentials_enabled"`
	Tiers              []string               `json:"tiers"`
	Models             []ProviderModelSummary `json:"models"`
}

func credentialTierLabel(auth *Auth) (tier string, isFree bool) {
	if auth == nil {
		return "", false
	}
	provider := canonicalSchedulingProvider(executorKeyFromAuth(auth))
	if provider == antigravityRelayProvider {
		t := antigravityrelay.Tier(auth.ID)
		free, known := antigravityrelay.IsFreeTier(auth.ID)
		return t, known && free
	}
	if auth.Attributes != nil {
		for _, k := range []string{"plan_type", "tier", "subscription_type"} {
			if v := strings.TrimSpace(auth.Attributes[k]); v != "" {
				lower := strings.ToLower(v)
				return v, strings.Contains(lower, "free")
			}
		}
	}
	if auth.Metadata != nil {
		for _, k := range []string{"plan_type", "tier", "subscription_type"} {
			if v, ok := auth.Metadata[k].(string); ok && strings.TrimSpace(v) != "" {
				trimmed := strings.TrimSpace(v)
				lower := strings.ToLower(trimmed)
				return trimmed, strings.Contains(lower, "free")
			}
		}
	}
	return "", false
}

// ProviderModelCatalog aggregates the union of models available across all
// enabled credentials of provider (strictly isolated to that provider family),
// together with tier breakdown and live local availability. No upstream
// requests are issued.
func (m *Manager) ProviderModelCatalog(ctx context.Context, provider string, now time.Time) ProviderModelCatalog {
	normProvider := canonicalSchedulingProvider(provider)
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	out := ProviderModelCatalog{
		Provider:   normProvider,
		ObservedAt: now,
		Tiers:      []string{},
		Models:     []ProviderModelSummary{},
	}
	if m == nil || normProvider == "" {
		return out
	}

	excludeZeroWeight := selectorExcludesZeroWeight(m.Selector())
	reg := registry.GetGlobalRegistry()
	isAntigravity := normProvider == antigravityRelayProvider

	type credEntry struct {
		auth         *Auth
		tier         string
		isFree       bool
		knownModels  map[string]string // canonical model ID -> display name
		catalogKnown bool
	}

	var creds []credEntry
	allTiers := map[string]struct{}{}
	unionDisplay := map[string]string{}
	unionIDs := map[string]string{} // lower -> preferred casing

	for _, auth := range m.List() {
		if auth == nil {
			continue
		}
		if canonicalSchedulingProvider(executorKeyFromAuth(auth)) != normProvider {
			continue
		}
		out.CredentialsTotal++
		if isAuthDisabled(auth) || hasTerminalAccountSuspension(auth) {
			continue
		}
		if excludeZeroWeight && authWeight(auth) <= 0 {
			continue
		}
		out.CredentialsEnabled++

		tier, isFree := credentialTierLabel(auth)
		if tier != "" {
			allTiers[tier] = struct{}{}
		}

		entry := credEntry{
			auth:        auth,
			tier:        tier,
			isFree:      isFree,
			knownModels: map[string]string{},
		}

		if isAntigravity {
			snap := antigravityrelay.EffectiveQuota(auth.ID, now)
			for _, item := range snap.Models.Items {
				id := strings.TrimSpace(item.Model)
				if id == "" {
					continue
				}
				lower := strings.ToLower(id)
				disp := ""
				if item.DisplayName != nil {
					disp = strings.TrimSpace(*item.DisplayName)
				}
				entry.knownModels[lower] = disp
				entry.catalogKnown = true
				if _, exists := unionIDs[lower]; !exists {
					unionIDs[lower] = id
				}
				if disp != "" && unionDisplay[lower] == "" {
					unionDisplay[lower] = disp
				}
			}
		}
		if !entry.catalogKnown {
			for _, mi := range reg.GetModelsForClient(auth.ID) {
				if mi == nil {
					continue
				}
				id := strings.TrimSpace(mi.ID)
				if id == "" {
					continue
				}
				lower := strings.ToLower(id)
				disp := strings.TrimSpace(mi.DisplayName)
				entry.knownModels[lower] = disp
				entry.catalogKnown = true
				if _, exists := unionIDs[lower]; !exists {
					unionIDs[lower] = id
				}
				if disp != "" && unionDisplay[lower] == "" {
					unionDisplay[lower] = disp
				}
			}
		}
		creds = append(creds, entry)
	}

	for tier := range allTiers {
		out.Tiers = append(out.Tiers, tier)
	}
	slices.Sort(out.Tiers)

	if len(unionIDs) == 0 {
		return out
	}

	sortedLowers := make([]string, 0, len(unionIDs))
	for lower := range unionIDs {
		sortedLowers = append(sortedLowers, lower)
	}
	slices.Sort(sortedLowers)

	cfg, _ := m.runtimeConfig.Load().(*config.Config)

	for _, lower := range sortedLowers {
		modelID := unionIDs[lower]
		summary := ProviderModelSummary{
			ID:          modelID,
			DisplayName: unionDisplay[lower],
			Tiers:       []string{},
		}
		if isAntigravity {
			summary.Bucket, _ = antigravityrelay.WeeklyBucketIDForModel(modelID)
		}
		modelTiers := map[string]struct{}{}
		var earliestRetry time.Time

		for _, cred := range creds {
			supported := false
			if cred.catalogKnown {
				_, supported = cred.knownModels[lower]
				if !supported && isAntigravity {
					s, k := antigravityrelay.SupportsModel(cred.auth.ID, modelID)
					supported = k && s
				}
			} else if isAntigravity {
				// Fail closed: do not assume an unprobed Antigravity credential
				// supports paid or any other models before fetchAvailableModels.
				supported = false
			} else {
				supported = m.authSupportsRouteModel(reg, cred.auth, modelID)
			}
			if !supported {
				continue
			}
			if normProvider == "codex" && cred.auth.AuthKind() != AuthKindAPIKey && codexAuthPlanType(cred.auth) == "" {
				continue
			}
			if isAuthModelUnsupportedByPlan(cred.auth, modelID, now) {
				continue
			}
			summary.SupportingCredentials++
			if cred.tier != "" {
				modelTiers[cred.tier] = struct{}{}
			}
			if cred.isFree {
				summary.FreeTierSupported = true
			}

			eval := m.evaluateStrictModelBudgetForCredential(ctx, cfg, reg, cred.auth, normProvider, modelID, isAntigravity, now)
			if eval.status == credBudgetConfirmed {
				summary.AvailableCredentials++
				continue
			}
			if eval.status == credBudgetBlocked && !eval.retryAt.IsZero() && eval.retryAt.After(now) {
				if earliestRetry.IsZero() || eval.retryAt.Before(earliestRetry) {
					earliestRetry = eval.retryAt
				}
			}
		}

		for tier := range modelTiers {
			summary.Tiers = append(summary.Tiers, tier)
		}
		slices.Sort(summary.Tiers)

		summary.Available = summary.AvailableCredentials > 0
		if !summary.Available && !earliestRetry.IsZero() {
			r := earliestRetry.UTC()
			summary.RetryAt = &r
		}
		out.Models = append(out.Models, summary)
	}

	return out
}
