package registry

import (
	"slices"
	"testing"

	"github.com/MoeForge/moego/json"
)

func TestEmbeddedCatalogIncludesGPT63Astra(t *testing.T) {
	for _, tier := range []struct {
		name   string
		models []*ModelInfo
	}{
		{name: "codex-team", models: GetCodexTeamModels()},
		{name: "codex-plus", models: GetCodexPlusModels()},
		{name: "codex-pro", models: GetCodexProModels()},
	} {
		model := findStaticModel(tier.models, codexAstra63ID)
		if model == nil {
			t.Fatalf("%s missing %s", tier.name, codexAstra63ID)
		}
		if !model.SupportConfigurationUpdate {
			t.Fatalf("%s %s support_configuration_update = false, want true", tier.name, codexAstra63ID)
		}
		if model.Thinking == nil {
			t.Fatalf("%s %s missing thinking support", tier.name, codexAstra63ID)
		}
		for _, level := range []string{"low", "medium", "high", "xhigh", "max", "ultra", "persistent"} {
			if !slices.Contains(model.Thinking.Levels, level) {
				t.Fatalf("%s %s thinking levels = %v, missing %q", tier.name, codexAstra63ID, model.Thinking.Levels, level)
			}
		}
	}

	levels := CodexClientModelThinkingLevels(codexAstra63ID)
	for _, level := range []string{"low", "medium", "high", "xhigh", "max", "ultra", "persistent"} {
		if !slices.Contains(levels, level) {
			t.Fatalf("embedded codex client %s levels = %v, missing %q", codexAstra63ID, levels, level)
		}
	}
	if !CodexClientModelUsesResponsesLite(codexAstra63ID) {
		t.Fatalf("embedded codex client %s use_responses_lite = false, want true", codexAstra63ID)
	}
}

func TestPreserveEmbeddedCodexAstra63AcrossRemoteRefresh(t *testing.T) {
	original := getModels()
	t.Cleanup(func() {
		modelsCatalogStore.mu.Lock()
		modelsCatalogStore.data = original
		modelsCatalogStore.mu.Unlock()
	})

	// Remote catalog without gpt-6.3-astra keeps the embedded entry.
	remoteWithout63 := []byte(`{
		"codex-team": [{"id":"gpt-6.2-astra","object":"model","owned_by":"openai","type":"openai"}],
		"codex-plus": [{"id":"gpt-6.2-astra","object":"model","owned_by":"openai","type":"openai"}],
		"codex-pro": [{"id":"gpt-6.2-astra","object":"model","owned_by":"openai","type":"openai"}]
	}`)
	if _, err := publishCatalogBytes(remoteWithout63); err != nil {
		t.Fatalf("publishCatalogBytes(without 6.3): %v", err)
	}
	if findStaticModel(GetCodexProModels(), codexAstra63ID) == nil {
		t.Fatal("expected embedded gpt-6.3-astra to be preserved when remote catalog omits it")
	}

	// Once remote publishes gpt-6.3-astra, the remote definition wins.
	remoteWith63 := []byte(`{
		"codex-pro": [
			{"id":"gpt-6.3-astra","object":"model","owned_by":"openai","type":"openai","display_name":"Remote GPT 6.3 Astra"},
			{"id":"gpt-6.2-astra","object":"model","owned_by":"openai","type":"openai"}
		]
	}`)
	if _, err := publishCatalogBytes(remoteWith63); err != nil {
		t.Fatalf("publishCatalogBytes(with 6.3): %v", err)
	}
	got := findStaticModel(GetCodexProModels(), codexAstra63ID)
	if got == nil || got.DisplayName != "Remote GPT 6.3 Astra" {
		t.Fatalf("remote gpt-6.3-astra = %+v, want remote display_name", got)
	}
}

func TestPreserveEmbeddedCodexClientAstra63(t *testing.T) {
	remoteWithout63 := testCodexClientCatalog(t,
		testCodexClientModel("gpt-6.2-astra", 3),
		testCodexClientModel("gpt-5.5", 2),
	)
	merged := preserveEmbeddedCodexClientAstra63(remoteWithout63)
	if err := ValidateCodexClientModelsJSON(merged); err != nil {
		t.Fatalf("merged catalog invalid: %v", err)
	}
	var payload codexClientModelsPayload
	if err := json.Unmarshal(merged, &payload); err != nil {
		t.Fatalf("unmarshal merged: %v", err)
	}
	found := false
	for _, m := range payload.Models {
		if m["slug"] == codexAstra63ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected merged codex client catalog to preserve %s", codexAstra63ID)
	}

	// Once remote provides gpt-6.3-astra, remote wins verbatim.
	remoteWith63 := testCodexClientCatalog(t,
		testCodexClientModel(codexAstra63ID, 1),
		testCodexClientModel("gpt-6.2-astra", 3),
	)
	if string(preserveEmbeddedCodexClientAstra63(remoteWith63)) != string(remoteWith63) {
		t.Fatal("expected remote catalog that already includes gpt-6.3-astra to remain unchanged")
	}

	// Synthetic catalogs without gpt-6.2-astra remain untouched.
	synthetic := testCodexClientCatalog(t, testCodexClientModel("gpt-5.5", 1))
	if string(preserveEmbeddedCodexClientAstra63(synthetic)) != string(synthetic) {
		t.Fatal("expected synthetic catalog without gpt-6.2-astra to remain unchanged")
	}
}
