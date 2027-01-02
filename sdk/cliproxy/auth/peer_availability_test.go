package auth

import (
	"context"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestInspectPoolAvailabilityForModelAtIncludesPeerExecutorAuth(t *testing.T) {
	const model = "peer-availability-claude-model"
	manager := NewManager(nil, nil, nil)
	// Register only the peer executor (no local "claude" executor).
	manager.RegisterExecutor(&aliasRoutingExecutor{id: PeerExecutorIdentifier})

	peerAuth := &Auth{
		ID:       "peer-claude-1",
		Provider: "claude",
		Status:   StatusActive,
		Attributes: map[string]string{
			AttributeAuthKind: AuthKindPeer,
			AttributePeerID:   "peer-node-1",
			AttributePeerURL:  "https://peer-node-1.example.ts.net",
		},
	}
	if _, errRegister := manager.Register(context.Background(), peerAuth); errRegister != nil {
		t.Fatalf("register peer auth: %v", errRegister)
	}
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(peerAuth.ID, peerAuth.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { reg.UnregisterClient(peerAuth.ID) })

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	snap := manager.inspectPoolAvailabilityForModelAt(
		context.Background(),
		[]string{"claude"},
		model,
		cliproxyexecutor.Options{},
		now,
		nil,
		false,
	)
	if snap.totalCandidates != 1 || !snap.hasUnblocked {
		t.Fatalf("inspectPoolAvailabilityForModelAt() = %+v, want totalCandidates=1 and hasUnblocked=true for peer-backed auth", snap)
	}
}
