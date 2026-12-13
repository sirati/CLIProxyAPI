package peer

import (
	"crypto/subtle"
	"path/filepath"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// AuthenticateInboundToken checks whether bearerToken matches any enabled inbound peer
// configured in cfg using constant-time comparison.
func AuthenticateInboundToken(cfg *config.Config, bearerToken string) (config.PeerInboundConfig, bool) {
	if cfg == nil {
		return config.PeerInboundConfig{}, false
	}
	token := strings.TrimSpace(bearerToken)
	if token == "" {
		return config.PeerInboundConfig{}, false
	}
	tokenBytes := []byte(token)
	var matched config.PeerInboundConfig
	found := false
	for _, in := range cfg.Peers.Inbound {
		if !in.IsEnabled() {
			continue
		}
		cand := strings.TrimSpace(in.Token)
		if cand == "" {
			continue
		}
		if len(cand) == len(tokenBytes) && subtle.ConstantTimeCompare([]byte(cand), tokenBytes) == 1 {
			matched = in
			found = true
		}
	}
	return matched, found
}

// ExposeMatches reports whether auth is allowed to be exposed by exposePolicy.
// Default-deny: if neither Providers nor Accounts is set, nothing is exposed.
func ExposeMatches(expose config.PeerExposeConfig, a *coreauth.Auth) bool {
	if a == nil || a.Disabled || a.Status == coreauth.StatusDisabled {
		return false
	}
	if !expose.HasAnySelection() {
		return false
	}
	if a.IsPeer() && !expose.AllowsTransit() {
		return false
	}
	if matchesAnyAccountSelector(expose.ExcludeAccounts, a) {
		return false
	}
	if matchesAnyAccountSelector(expose.Accounts, a) {
		return true
	}
	provider := strings.ToLower(strings.TrimSpace(a.Provider))
	if provider != "" {
		for _, allowedProvider := range expose.Providers {
			p := strings.ToLower(strings.TrimSpace(allowedProvider))
			if p == "*" || p == "all" || p == provider {
				return true
			}
		}
	}
	return false
}

func matchesAnyAccountSelector(selectors []string, a *coreauth.Auth) bool {
	if len(selectors) == 0 || a == nil {
		return false
	}
	id := strings.TrimSpace(a.ID)
	label := strings.TrimSpace(a.Label)
	fileName := strings.TrimSpace(a.FileName)
	baseName := ""
	if fileName != "" {
		baseName = filepath.Base(fileName)
	}
	index := strings.TrimSpace(a.Index)
	canonical := a.PeerCanonicalID()
	email := ""
	if a.Metadata != nil {
		if rawEmail, ok := a.Metadata["email"].(string); ok {
			email = strings.TrimSpace(rawEmail)
		}
	}

	for _, raw := range selectors {
		sel := strings.TrimSpace(raw)
		if sel == "" {
			continue
		}
		if sel == "*" {
			return true
		}
		if strings.EqualFold(sel, id) ||
			(label != "" && strings.EqualFold(sel, label)) ||
			(fileName != "" && strings.EqualFold(sel, fileName)) ||
			(baseName != "" && strings.EqualFold(sel, baseName)) ||
			(index != "" && strings.EqualFold(sel, index)) ||
			(canonical != "" && strings.EqualFold(sel, canonical)) ||
			(email != "" && strings.EqualFold(sel, email)) {
			return true
		}
	}
	return false
}

// FilterExposedAuths returns the subset of auths permitted by inbound.Expose.
func FilterExposedAuths(inbound config.PeerInboundConfig, auths []*coreauth.Auth) []*coreauth.Auth {
	if !inbound.IsEnabled() || !inbound.Expose.HasAnySelection() || len(auths) == 0 {
		return nil
	}
	out := make([]*coreauth.Auth, 0, len(auths))
	for _, a := range auths {
		if ExposeMatches(inbound.Expose, a) {
			out = append(out, a)
		}
	}
	return out
}

// AllowedAuthIDSet builds a lookup set of auth IDs allowed for inbound.
func AllowedAuthIDSet(inbound config.PeerInboundConfig, auths []*coreauth.Auth) map[string]struct{} {
	allowed := FilterExposedAuths(inbound, auths)
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		if a != nil && a.ID != "" {
			set[a.ID] = struct{}{}
		}
	}
	return set
}

// ResolveTargetRouteID maps an incoming X-CPA-Peer-Target route handle back to an
// authorized local/transit *coreauth.Auth in allowed.
func ResolveTargetRouteID(localServerID string, allowed []*coreauth.Auth, target string) (*coreauth.Auth, bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, false
	}
	for _, a := range allowed {
		if a == nil {
			continue
		}
		if RouteID(localServerID, a.ID) == target {
			return a, true
		}
		if a.IsPeer() && a.PeerCanonicalID() == target {
			return a, true
		}
		if !a.IsPeer() && CanonicalAccountID(localServerID, a.ID) == target {
			return a, true
		}
	}
	return nil, false
}

// SafeAccountLabel returns a human-readable non-secret label for peer display.
func SafeAccountLabel(a *coreauth.Auth) string {
	if a == nil {
		return ""
	}
	if label := strings.TrimSpace(a.Label); label != "" {
		return label
	}
	if a.FileName != "" {
		base := filepath.Base(a.FileName)
		base = strings.TrimSuffix(base, filepath.Ext(base))
		if base != "" {
			return base
		}
	}
	if a.Provider != "" && a.Index != "" {
		shortIdx := a.Index
		if len(shortIdx) > 8 {
			shortIdx = shortIdx[:8]
		}
		return a.Provider + "-" + shortIdx
	}
	return a.Provider
}

// ProtocolsForProvider lists the native API protocols that can reach provider on CLIProxyAPI.
func ProtocolsForProvider(provider string) []string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "antigravity":
		return []string{"antigravity-relay", "gemini", "claude", "openai"}
	case "claude":
		return []string{"claude", "openai", "openai-response"}
	case "codex":
		return []string{"openai-response", "openai", "claude"}
	case "gemini", "vertex", "aistudio", "gemini-cli":
		return []string{"gemini", "interactions", "openai", "claude"}
	default:
		return []string{"openai", "openai-response", "claude"}
	}
}
