package registry

import (
	"strings"
	"sync"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
)

const (
	codexAstra63ID     = "gpt-6.3-astra"
	codexAstra62Anchor = "gpt-6.2-astra"
)

var (
	embeddedAstra63Once       sync.Once
	embeddedAstra63Team       *ModelInfo
	embeddedAstra63Plus       *ModelInfo
	embeddedAstra63Pro        *ModelInfo
	embeddedAstra63ClientOnce sync.Once
	embeddedAstra63ClientRaw  json.RawMessage
)

func loadEmbeddedAstra63Models() {
	var embedded staticModelsJSON
	if err := json.Unmarshal(embeddedModelsJSON, &embedded); err != nil {
		return
	}
	embeddedAstra63Team = findStaticModel(embedded.CodexTeam, codexAstra63ID)
	embeddedAstra63Plus = findStaticModel(embedded.CodexPlus, codexAstra63ID)
	embeddedAstra63Pro = findStaticModel(embedded.CodexPro, codexAstra63ID)
}

func loadEmbeddedAstra63ClientModel() {
	var payload struct {
		Models []json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(embeddedCodexClientModelsJSON, &payload); err != nil {
		return
	}
	for _, entry := range payload.Models {
		slug := strings.TrimSpace(ojson.GetBytesNoCopy(entry, "slug").String())
		if strings.EqualFold(slug, codexAstra63ID) {
			embeddedAstra63ClientRaw = append(json.RawMessage(nil), entry...)
			return
		}
	}
}

// preserveEmbeddedCodexAstra63 keeps the embedded gpt-6.3-astra entry across
// remote models.json refreshes until the remote catalog publishes gpt-6.3-astra.
func preserveEmbeddedCodexAstra63(parsed *staticModelsJSON) {
	if parsed == nil {
		return
	}
	embeddedAstra63Once.Do(loadEmbeddedAstra63Models)
	parsed.CodexTeam = prependModelIfAnchoredMissing(parsed.CodexTeam, embeddedAstra63Team)
	parsed.CodexPlus = prependModelIfAnchoredMissing(parsed.CodexPlus, embeddedAstra63Plus)
	parsed.CodexPro = prependModelIfAnchoredMissing(parsed.CodexPro, embeddedAstra63Pro)
}

func prependModelIfAnchoredMissing(models []*ModelInfo, embedded *ModelInfo) []*ModelInfo {
	if embedded == nil || len(models) == 0 {
		return models
	}
	hasAnchor := false
	for _, m := range models {
		if m == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(m.ID), codexAstra63ID) {
			return models
		}
		if strings.EqualFold(strings.TrimSpace(m.ID), codexAstra62Anchor) {
			hasAnchor = true
		}
	}
	if !hasAnchor {
		return models
	}
	out := make([]*ModelInfo, 0, len(models)+1)
	out = append(out, cloneModelInfo(embedded))
	out = append(out, models...)
	return out
}

// preserveEmbeddedCodexClientAstra63 keeps the embedded gpt-6.3-astra template
// across remote codex_client_models.json refreshes until the remote catalog adds it.
func preserveEmbeddedCodexClientAstra63(data []byte) []byte {
	embeddedAstra63ClientOnce.Do(loadEmbeddedAstra63ClientModel)
	if len(embeddedAstra63ClientRaw) == 0 || len(data) == 0 {
		return data
	}
	var payload struct {
		Models []json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(data, &payload); err != nil || len(payload.Models) == 0 {
		return data
	}
	hasAnchor := false
	for _, entry := range payload.Models {
		slug := strings.TrimSpace(ojson.GetBytesNoCopy(entry, "slug").String())
		if strings.EqualFold(slug, codexAstra63ID) {
			return data
		}
		if strings.EqualFold(slug, codexAstra62Anchor) {
			hasAnchor = true
		}
	}
	if !hasAnchor {
		return data
	}
	merged := make([]json.RawMessage, 0, len(payload.Models)+1)
	merged = append(merged, embeddedAstra63ClientRaw)
	merged = append(merged, payload.Models...)
	encoded, err := json.Marshal(struct {
		Models []json.RawMessage `json:"models"`
	}{Models: merged})
	if err != nil {
		return data
	}
	return encoded
}
