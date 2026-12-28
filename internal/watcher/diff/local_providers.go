package diff

import (
	"fmt"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// DiffLocalProviders produces human-readable summary lines for local-providers changes.
func DiffLocalProviders(oldList, newList []config.LocalProviderConfig) []string {
	changes := make([]string, 0)
	oldMap := make(map[string]config.LocalProviderConfig, len(oldList))
	newMap := make(map[string]config.LocalProviderConfig, len(newList))
	for _, p := range oldList {
		oldMap[strings.ToLower(strings.TrimSpace(p.Name))] = p
	}
	for _, p := range newList {
		newMap[strings.ToLower(strings.TrimSpace(p.Name))] = p
	}

	keys := make([]string, 0, len(oldMap)+len(newMap))
	seen := make(map[string]struct{}, len(oldMap)+len(newMap))
	for k := range oldMap {
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	for k := range newMap {
		if _, ok := seen[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	for _, key := range keys {
		oldP, inOld := oldMap[key]
		newP, inNew := newMap[key]
		switch {
		case !inOld && inNew:
			changes = append(changes, fmt.Sprintf("provider added: %s (base-url=%s, harnesses=%v)", newP.Name, formatURL(newP.BaseURL), newP.Harnesses))
		case inOld && !inNew:
			changes = append(changes, fmt.Sprintf("provider removed: %s", oldP.Name))
		default:
			var parts []string
			if oldP.Disabled != newP.Disabled {
				parts = append(parts, fmt.Sprintf("disabled: %t -> %t", oldP.Disabled, newP.Disabled))
			}
			if strings.TrimSpace(oldP.BaseURL) != strings.TrimSpace(newP.BaseURL) {
				parts = append(parts, fmt.Sprintf("base-url: %s -> %s", formatURL(oldP.BaseURL), formatURL(newP.BaseURL)))
			}
			if strings.TrimSpace(oldP.CatalogURL) != strings.TrimSpace(newP.CatalogURL) {
				parts = append(parts, fmt.Sprintf("catalog-url: %s -> %s", formatURL(oldP.CatalogURL), formatURL(newP.CatalogURL)))
			}
			if strings.TrimSpace(oldP.APIFormat) != strings.TrimSpace(newP.APIFormat) {
				parts = append(parts, fmt.Sprintf("api-format: %s -> %s", oldP.APIFormat, newP.APIFormat))
			}
			if !slices.Equal(oldP.Harnesses, newP.Harnesses) {
				parts = append(parts, fmt.Sprintf("harnesses: %v -> %v", oldP.Harnesses, newP.Harnesses))
			}
			if strings.TrimSpace(oldP.Prefix) != strings.TrimSpace(newP.Prefix) {
				parts = append(parts, fmt.Sprintf("prefix: %q -> %q", oldP.Prefix, newP.Prefix))
			}
			if strings.TrimSpace(oldP.APIKey) != strings.TrimSpace(newP.APIKey) {
				parts = append(parts, "api-key: updated")
			}
			if strings.TrimSpace(oldP.PollInterval) != strings.TrimSpace(newP.PollInterval) {
				parts = append(parts, fmt.Sprintf("poll-interval: %s -> %s", oldP.PollInterval, newP.PollInterval))
			}
			if len(oldP.Models) != len(newP.Models) {
				parts = append(parts, fmt.Sprintf("model-overrides: %d -> %d", len(oldP.Models), len(newP.Models)))
			}
			if len(parts) > 0 {
				changes = append(changes, fmt.Sprintf("provider updated: %s (%s)", newP.Name, strings.Join(parts, ", ")))
			}
		}
	}
	return changes
}
