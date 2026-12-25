package cliproxy

import (
	"context"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestWeightedRoundRobinRoutingSelector(t *testing.T) {
	state := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{Strategy: "wrr"},
	})
	if state.strategy != "weighted-round-robin" {
		t.Fatalf("strategy = %q, want weighted-round-robin", state.strategy)
	}
	if _, ok := newRoutingSelector(state).(*coreauth.WeightedRoundRobinSelector); !ok {
		t.Fatalf("selector type = %T, want *auth.WeightedRoundRobinSelector", newRoutingSelector(state))
	}
}

func TestServiceRejectsInvalidCredentialWeightConfigCommit(t *testing.T) {
	originalCfg := &internalconfig.Config{}
	service := &Service{cfg: originalCfg}
	invalidWeight := internalconfig.MaxCredentialWeight + 1
	newCfg := &internalconfig.Config{
		VertexCompatAPIKey: []internalconfig.VertexCompatKey{{
			APIKey: "vertex-key",
			Weight: &invalidWeight,
		}},
	}

	if service.applyConfigUpdateWithAuthSynthesis(nil, newCfg, true) {
		t.Fatal("hot config application accepted an invalid credential weight")
	}
	if service.cfg != originalCfg {
		t.Fatal("invalid hot config replaced the active config")
	}
	if service.configSequence != 0 {
		t.Fatalf("config sequence = %d, want 0", service.configSequence)
	}
}

type trackingStoppableSelector struct {
	stopped bool
}

func (s *trackingStoppableSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*coreauth.Auth) (*coreauth.Auth, error) {
	return nil, nil
}

func (s *trackingStoppableSelector) Stop() {
	s.stopped = true
}

func TestApplyManagerConfigStopsReplacedServiceAffinitySelector(t *testing.T) {
	tracking := &trackingStoppableSelector{}
	service := &Service{
		coreManager: coreauth.NewManager(nil, tracking, nil),
	}

	newCfg := &internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			Strategy: "round-robin",
		},
	}
	commit := configCommit{cfg: newCfg, sequence: 1}
	if !service.applyManagerConfig(context.Background(), commit) {
		t.Fatal("applyManagerConfig failed")
	}

	if !tracking.stopped {
		t.Fatal("expected replaced selector to be stopped during routing config apply")
	}
}

func TestClaudeWeeklyResetFirstRoutingSelectorSitsInsideAffinity(t *testing.T) {
	state := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{Strategy: "wrr", SessionAffinity: true, ClaudeWeeklyResetFirst: true},
	})
	selector := newRoutingSelector(state)
	affinity, ok := selector.(*coreauth.SessionAffinitySelector)
	if !ok {
		t.Fatalf("selector type = %T, want *auth.SessionAffinitySelector", selector)
	}
	defer affinity.Stop()

	state.sessionAffinity = false
	weekly, ok := newRoutingSelector(state).(*coreauth.ClaudeWeeklyResetFirstSelector)
	if !ok {
		t.Fatalf("selector type = %T, want *auth.ClaudeWeeklyResetFirstSelector", newRoutingSelector(state))
	}
	if _, ok := weekly.Fallback.(*coreauth.WeightedRoundRobinSelector); !ok {
		t.Fatalf("fallback type = %T, want *auth.WeightedRoundRobinSelector", weekly.Fallback)
	}
}

func TestNewRoutingSelectorWithExistingPreservesWeeklyTrackerAndWeightedSelector(t *testing.T) {
	state := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{Strategy: "wrr", SessionAffinity: true, ClaudeWeeklyResetFirst: true},
	})
	first := newRoutingSelectorWithExisting(state, nil)
	if affinity, ok := first.(*coreauth.SessionAffinitySelector); ok {
		defer affinity.Stop()
	}
	firstWeighted := coreauth.UnwrapWeightedRoundRobinSelector(first)
	if firstWeighted == nil {
		t.Fatal("expected UnwrapWeightedRoundRobinSelector to unwrap through SessionAffinitySelector and ClaudeWeeklyResetFirstSelector")
	}

	second := newRoutingSelectorWithExisting(state, first)
	if affinity, ok := second.(*coreauth.SessionAffinitySelector); ok {
		defer affinity.Stop()
	}
	if gotWeighted := coreauth.UnwrapWeightedRoundRobinSelector(second); gotWeighted != firstWeighted {
		t.Fatal("expected WeightedRoundRobinSelector instance to be preserved across config rebuild")
	}
	if coreauth.UnwrapClaudeWeeklyResetFirstSelector(second) == nil {
		t.Fatal("expected ClaudeWeeklyResetFirstSelector in rebuilt selector")
	}
}
