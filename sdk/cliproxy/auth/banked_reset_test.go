package auth

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

const fullStatus = `{"five_hour":{"utilization":100},"seven_day":{"utilization":40},"cedar_ember":{"eligible":true,"at_limit":true,"grants":[{"id":"a","resets_left":2,"resets_total":2,"usable_now":true,"clears":["five_hour","seven_day"]},{"id":"b","resets_total":1,"resets_left":1,"usable_now":true,"clears":["five_hour"]}]}}`

type bankedExecutor struct {
	*usageGuardExecutor
	status, answer string
	posts          atomic.Int32
	grant          atomic.Value
	before         func()
}

func (e *bankedExecutor) HttpRequest(ctx context.Context, a *Auth, req *http.Request) (*http.Response, error) {
	body := e.status
	if req.Method == "POST" {
		raw, _ := io.ReadAll(req.Body)
		e.grant.Store(ojson.GetBytes(raw, "grant_id").String())
		e.posts.Add(1)
		body = e.answer
	} else if e.before != nil {
		e.before()
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestBankedReset(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "reset.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	a := &Auth{ID: "test", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"account_uuid": "account", "organization_uuid": "11111111-2222-3333-4444-555555555555"}}
	m, base, _ := newUsageGuardManager(t, "claude", "opus", a)
	e := &bankedExecutor{usageGuardExecutor: base, status: fullStatus, answer: `{"result":"reset"}`}
	m.RegisterExecutor(e)
	a, _ = m.GetByID(a.ID)
	plan := func() BankedResetPlan {
		p, err := m.ConfigureBankedReset(ctx, a, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	set := func(ids ...string) {
		p := plan()
		p.Until = nil
		p.Grants = append([]string{}, ids...)
		if _, err := m.ConfigureBankedReset(ctx, a, &p); err != nil {
			t.Fatal(err)
		}
	}
	m.tryBankedReset(ctx, a)
	if e.posts.Load() != 0 || plan().State != "off" {
		t.Fatal("spent without permission")
	}
	set("b", "a")
	for _, body := range []string{
		strings.Replace(fullStatus, "100", "15", 1),
		strings.Replace(fullStatus, "100", "99", 1),
		strings.Replace(fullStatus, `"at_limit":true`, `"at_limit":false`, 1),
		strings.ReplaceAll(fullStatus, `"five_hour"`, `"seven_day_overage_included"`),
		strings.ReplaceAll(fullStatus, `"usable_now":true`, `"paused":true,"usable_now":true`),
		strings.ReplaceAll(fullStatus, `"usable_now":true`, `"ends_at":"2020-01-01T00:00:00Z","usable_now":true`),
	} {
		e.status = body
		m.tryBankedReset(ctx, a)
		if e.posts.Load() != 0 {
			t.Fatal("spent without shared exhaustion and eligible grant")
		}
	}
	e.status = fullStatus
	e.before = func() { set() }
	m.tryBankedReset(ctx, a)
	if e.posts.Load() != 0 {
		t.Fatal("revocation during preflight ignored")
	}
	e.before = nil
	set("b", "a")
	r, _ := readReset(ctx, a)
	past := time.Now().Add(-time.Hour)
	r.Until = &past
	if err := r.save(ctx); err != nil {
		t.Fatal(err)
	}
	m.tryBankedReset(ctx, a)
	if e.posts.Load() != 0 || plan().State != "expired" {
		t.Fatal("expiry ignored")
	}
	set("b", "a")
	exhaustUsage(t, m, a, "opus")
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { m.tryBankedReset(ctx, a) })
	}
	wg.Wait()
	current, _ := m.GetByID(a.ID)
	if e.posts.Load() != 1 || e.grant.Load() != "b" || plan().State != "waiting" || current.Quota.Exceeded {
		t.Fatalf("posts=%d plan=%+v cooldown=%v", e.posts.Load(), plan(), current.Quota.Exceeded)
	}
	m.tryBankedReset(ctx, current)
	if e.posts.Load() != 1 {
		t.Fatal("spent twice on one exhaustion")
	}
	m.rearmBankedReset(ctx, current)
	e.answer = "invalid"
	m.tryBankedReset(ctx, current)
	m.tryBankedReset(ctx, current)
	if e.posts.Load() != 2 || e.grant.Load() != "a" || plan().State != "unknown" {
		t.Fatal("ambiguous response replayed or queue order wrong")
	}
}

func TestBankedResetSharedSignals(t *testing.T) {
	for _, key := range []string{"7d_oi", "overage", "7d_opus", "7d_sonnet", "5h", "7d"} {
		want := key == "5h" || key == "7d"
		for suffix, value := range map[string]string{"Status": "rejected", "Utilization": "1.0"} {
			if claudeSharedLimit(http.Header{"Anthropic-Ratelimit-Unified-" + key + "-" + suffix: {value}}) != want {
				t.Fatalf("incorrect scope for %s %s", key, suffix)
			}
		}
	}
}
