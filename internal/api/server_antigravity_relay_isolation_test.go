package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/cache"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestAntigravityRelayFailoverIsolatesSignaturesIDsProjectAndCheckpoints(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)

	const (
		rawCascade = "11111111-1111-4111-8111-111111111111"
		rawTraj    = "22222222-2222-4222-8222-222222222222"
		rawExec1   = "33333333-3333-4333-8333-333333333333"
		rawExec2   = "44444444-4444-4444-8444-444444444444"
		rawExec3   = "55555555-5555-4555-8555-555555555555"
		rawSub     = "66666666-6666-4666-8666-666666666666"
		rawChk     = "77777777-7777-4777-8777-777777777777"
		sigA1      = "sig-owned-by-account-A-turn-1-opaque-payload-0000000000000000000001"
		sigA2      = "sig-owned-by-account-A-turn-2-opaque-payload-0000000000000000000002"
		sigB3      = "sig-owned-by-account-B-turn-3-opaque-payload-0000000000000000000003"
		projA      = "personal-managed-project-alpha-99"
	)
	rawSessionID := helps.HashAntigravitySessionID([]byte(rawCascade))

	var mu sync.Mutex
	token1GenCalls := 0
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		switch {
		case strings.HasSuffix(call.Path, ":loadCodeAssist"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"cloudaicompanionProject":"`+projA+`"}`)
		case strings.HasSuffix(call.Path, ":streamGenerateContent"):
			if call.Token == "token-1" {
				mu.Lock()
				token1GenCalls++
				n := token1GenCalls
				mu.Unlock()
				if n == 1 {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"read_file\",\"args\":{}},\"thoughtSignature\":\""+sigA1+"\"}]},\"finishReason\":\"STOP\"}]}}\n\n")
					return
				}
				if n == 2 {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"turn2\",\"thoughtSignature\":\""+sigA2+"\"}]},\"finishReason\":\"STOP\"}]}}\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":{"code":429,"message":"You have exhausted your capacity on this model. Your quota will reset after 2h.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"7200s"}]}}`)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"write_file\",\"args\":{}},\"thoughtSignature\":\""+sigB3+"\"}]},\"finishReason\":\"STOP\"}]}}\n\n")
		default:
			answerOK(w, call)
		}
	})

	credA := withPriority(relayCredential("ag-a", "a@example.com", "token-1"), "10")
	credB := withPriority(relayCredential("ag-b", "b@example.com", "token-2"), "1")
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB}})

	// Step 0: loadCodeAssist binds Account A and records personal project projA.
	resp, _ := rt.agy(t, relayRequest{path: "/agy/iso/v1internal:loadCodeAssist", body: `{}`})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loadCodeAssist status = %d", resp.StatusCode)
	}

	// Turn 1 on Account A: must pass byte-for-byte unchanged.
	turn1Body := `{"project":"` + projA + `","requestId":"agent/` + rawCascade + `/1000/` + rawTraj + `/0","model":"` + relayModel + `","userAgent":"antigravity","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","request_id":"` + rawTraj + `-0"}}}`
	resp, _ = rt.agy(t, relayRequest{path: "/agy/iso/v1internal:streamGenerateContent?alt=sse", body: turn1Body})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 1 status = %d", resp.StatusCode)
	}
	calls := upstream.snapshot()
	if got := calls[len(calls)-1]; got.Token != "token-1" || got.Body != turn1Body {
		t.Fatalf("turn 1 was modified on same-account first turn: token=%s body=%s", got.Token, got.Body)
	}

	// Turn 2 on Account A: echoes sigA1 and last_execution_id; still same account, so byte-for-byte unchanged.
	turn2Body := `{"project":"` + projA + `","requestId":"agent/` + rawCascade + `/2000/` + rawTraj + `/1","model":"` + relayModel + `","userAgent":"antigravity","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"read_file","args":{}},"thoughtSignature":"` + sigA1 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"ok":true}}}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","last_execution_id":"` + rawExec1 + `","request_id":"` + rawTraj + `-1"}}}`
	resp, _ = rt.agy(t, relayRequest{path: "/agy/iso/v1internal:streamGenerateContent?alt=sse", body: turn2Body})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 2 status = %d", resp.StatusCode)
	}
	calls = upstream.snapshot()
	if got := calls[len(calls)-1]; got.Token != "token-1" || got.Body != turn2Body {
		t.Fatalf("turn 2 was modified on same-account turn: token=%s body=%s", got.Token, got.Body)
	}

	// Turn 3: Account A hits QUOTA_EXHAUSTED -> seamless failover to Account B (unknown project).
	turn3Body := `{"project":"` + projA + `","requestId":"agent/` + rawCascade + `/3000/` + rawTraj + `/2","model":"` + relayModel + `","userAgent":"antigravity","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"read_file","args":{}},"thoughtSignature":"` + sigA1 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"ok":true}}}]},{"role":"model","parts":[{"text":"turn2","thoughtSignature":"` + sigA2 + `"}]},{"role":"user","parts":[{"text":"continue"}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","last_execution_id":"` + rawExec2 + `","request_id":"` + rawTraj + `-2"}}}`
	resp, _ = rt.agy(t, relayRequest{
		path:   "/agy/iso/v1internal:streamGenerateContent?alt=sse",
		body:   turn3Body,
		header: http.Header{"X-Goog-User-Project": {projA}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 3 failover status = %d", resp.StatusCode)
	}
	calls = upstream.snapshot()
	callB3 := calls[len(calls)-1]
	if callB3.Token != "token-2" {
		t.Fatalf("turn 3 went to %s, want token-2", callB3.Token)
	}
	// Personal project of A must never reach B in body or header.
	if strings.Contains(callB3.Body, projA) || callB3.Header.Get("X-Goog-User-Project") == projA {
		t.Fatalf("Account A's personal project leaked to Account B: header=%q body=%s", callB3.Header.Get("X-Goog-User-Project"), callB3.Body)
	}
	// Foreign thought signatures must be completely scrubbed, and functionCall must carry Gemini bypass sentinel.
	if strings.Contains(callB3.Body, sigA1) || strings.Contains(callB3.Body, sigA2) {
		t.Fatalf("Account A thoughtSignature leaked to Account B: %s", callB3.Body)
	}
	if gotSig := ojson.Get(callB3.Body, "request.contents.1.parts.0.thoughtSignature").String(); gotSig != "skip_thought_signature_validator" {
		t.Fatalf("functionCall signature on failover = %q, want skip_thought_signature_validator", gotSig)
	}
	// All conversation IDs must be valid, distinct UUIDv4s with consistent relationships and matching FNV-1a sessionId.
	cascB := ojson.Get(callB3.Body, "request.labels.cascade_id").String()
	rootB := ojson.Get(callB3.Body, "request.labels.root_cascade_id").String()
	trajB := ojson.Get(callB3.Body, "request.labels.trajectory_id").String()
	execB := ojson.Get(callB3.Body, "request.labels.last_execution_id").String()
	reqLabelB := ojson.Get(callB3.Body, "request.labels.request_id").String()
	topReqB := ojson.Get(callB3.Body, "requestId").String()
	sessB := ojson.Get(callB3.Body, "request.sessionId").String()
	for name, val := range map[string]string{"cascade_id": cascB, "trajectory_id": trajB, "last_execution_id": execB} {
		if _, errParse := uuid.Parse(val); errParse != nil {
			t.Fatalf("%s = %q is not a valid UUID: %v", name, val, errParse)
		}
	}
	if cascB == rawCascade || trajB == rawTraj || execB == rawExec2 {
		t.Fatalf("Account A raw IDs leaked to Account B: casc=%s traj=%s exec=%s", cascB, trajB, execB)
	}
	if rootB != cascB {
		t.Fatalf("root_cascade_id = %q, want %q", rootB, cascB)
	}
	if reqLabelB != trajB+"-2" {
		t.Fatalf("labels.request_id = %q, want %q", reqLabelB, trajB+"-2")
	}
	if topReqB != "agent/"+cascB+"/3000/"+trajB+"/2" {
		t.Fatalf("requestId = %q, want agent/%s/3000/%s/2", topReqB, cascB, trajB)
	}
	wantSessB := helps.HashAntigravitySessionID([]byte(cascB))
	if sessB != wantSessB || sessB == rawSessionID {
		t.Fatalf("sessionId = %q, want FNV(%s)=%q", sessB, cascB, wantSessB)
	}

	// Turn 4 on Account B: carries BOTH sigA1 (foreign -> scrubbed) AND sigB3 (owned by B -> preserved!)
	// and must deterministically reuse the exact same cascB, trajB and sessB.
	turn4Body := `{"project":"` + projA + `","requestId":"agent/` + rawCascade + `/4000/` + rawTraj + `/3","model":"` + relayModel + `","userAgent":"antigravity","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"read_file","args":{}},"thoughtSignature":"` + sigA1 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":{"ok":true}}}]},{"role":"model","parts":[{"functionCall":{"name":"write_file","args":{}},"thoughtSignature":"` + sigB3 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"write_file","response":{"ok":true}}}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","last_execution_id":"` + rawExec3 + `","request_id":"` + rawTraj + `-3"}}}`
	resp, _ = rt.agy(t, relayRequest{path: "/agy/iso/v1internal:streamGenerateContent?alt=sse", body: turn4Body})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 4 status = %d", resp.StatusCode)
	}
	calls = upstream.snapshot()
	callB4 := calls[len(calls)-1]
	if callB4.Token != "token-2" {
		t.Fatalf("turn 4 token = %s, want token-2", callB4.Token)
	}
	if ojson.Get(callB4.Body, "request.labels.cascade_id").String() != cascB ||
		ojson.Get(callB4.Body, "request.labels.trajectory_id").String() != trajB ||
		ojson.Get(callB4.Body, "request.sessionId").String() != wantSessB {
		t.Fatalf("turn 4 remapped IDs drifted from turn 3: %s", callB4.Body)
	}
	if strings.Contains(callB4.Body, sigA1) {
		t.Fatalf("turn 4 leaked Account A's signature: %s", callB4.Body)
	}
	if !strings.Contains(callB4.Body, sigB3) {
		t.Fatalf("turn 4 wrongly scrubbed Account B's own signature: %s", callB4.Body)
	}

	// Checkpoint call on Account B (only has requestId checkpoint/<uid> and sessionId, no cascade_id):
	// must remap sessionId to FNV(cascB) and remap checkpoint UUID.
	chkBody := `{"project":"` + projA + `","requestId":"checkpoint/` + rawChk + `","model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"summarize"}]}],"sessionId":"` + rawSessionID + `"}}`
	resp, _ = rt.agy(t, relayRequest{path: "/agy/iso/v1internal:generateContent", body: chkBody})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("checkpoint status = %d", resp.StatusCode)
	}
	calls = upstream.snapshot()
	callChk := calls[len(calls)-1]
	if ojson.Get(callChk.Body, "request.sessionId").String() != wantSessB {
		t.Fatalf("checkpoint sessionId = %q, want %q", ojson.Get(callChk.Body, "request.sessionId").String(), wantSessB)
	}
	if ojson.Get(callChk.Body, "requestId").String() == "checkpoint/"+rawChk {
		t.Fatalf("checkpoint requestId was not remapped: %s", callChk.Body)
	}

	// Subagent call on Account B whose parent_cascade_id and root_cascade_id point to rawCascade:
	// must map parent/root to cascB so hierarchy stays intact on B without leaking A's UUID.
	subBody := `{"project":"` + projA + `","requestId":"agent/` + rawSub + `/5000/` + rawTraj + `/0","model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"sub"}]}],"sessionId":"` + helps.HashAntigravitySessionID([]byte(rawSub)) + `","labels":{"cascade_id":"` + rawSub + `","root_cascade_id":"` + rawCascade + `","parent_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","request_id":"` + rawTraj + `-0"}}}`
	resp, _ = rt.agy(t, relayRequest{path: "/agy/iso/v1internal:generateContent", body: subBody})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("subagent status = %d", resp.StatusCode)
	}
	calls = upstream.snapshot()
	callSub := calls[len(calls)-1]
	if ojson.Get(callSub.Body, "request.labels.root_cascade_id").String() != cascB ||
		ojson.Get(callSub.Body, "request.labels.parent_cascade_id").String() != cascB {
		t.Fatalf("subagent parent/root did not map to cascB (%s): %s", cascB, callSub.Body)
	}
	if ojson.Get(callSub.Body, "request.labels.cascade_id").String() == rawSub {
		t.Fatalf("subagent cascade_id was not remapped: %s", callSub.Body)
	}
}

func TestAntigravityRelayV1AlphaGETAndClaudeSignatureScrubbing(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)

	const (
		rawCascade = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		rawTraj    = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
		sigClaudeA = "sig-claude-owned-by-A-opaque-thinking-signature-0000000000000000001"
	)
	rawSessionID := helps.HashAntigravitySessionID([]byte(rawCascade))

	var mu sync.Mutex
	aStreamCalls := 0
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		switch {
		case call.Method == http.MethodGet && call.Path == "/v1alpha:fetchConfig":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"availableExperiences":[{"name":"exp-claude-prod","model":{"modelId":"claude-sonnet-4-6"},"surfaceConfig":{"clientModelEnumName":"MODEL_PLACEHOLDER_M35"}}]}`)
		case call.Method == http.MethodGet && call.Path == "/v1alpha:fetchLicenses":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"userTier":"g1-ultra-tier","availableCredits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"250"}]}`)
		case call.Method == http.MethodGet && call.Path == "/v1alpha:fetchQuotaStatus":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"groups":[{"displayName":"Claude","buckets":[{"bucketId":"c5h","remainingFraction":0.8}]}]}`)
		case call.Path == "/v1alpha:streamGenerateContent":
			if call.Token == "token-1" {
				mu.Lock()
				aStreamCalls++
				n := aStreamCalls
				mu.Unlock()
				if n == 1 {
					w.Header().Set("Content-Type", "text/event-stream")
					// v1alpha responses are unwrapped {"candidates":[...]}.
					_, _ = io.WriteString(w, "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"private reasoning\",\"thoughtSignature\":\""+sigClaudeA+"\"},{\"text\":\"answer 1\"}]},\"finishReason\":\"STOP\"}]}\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Quota exhausted","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"1800s"}]}}`)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"answer 2 from B\"}]},\"finishReason\":\"STOP\"}]}\n\n")
		default:
			answerOK(w, call)
		}
	})

	credA := withPriority(relayCredential("ag-a", "a@example.com", "token-1"), "10")
	credB := withPriority(relayCredential("ag-b", "b@example.com", "token-2"), "1")
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB}})

	// GET v1alpha control-plane routes must be accepted and passively captured.
	for _, path := range []string{
		"/agy/v1a/v1alpha:fetchConfig",
		"/agy/v1a/v1alpha:fetchLicenses",
		"/agy/v1a/v1alpha:fetchQuotaStatus",
	} {
		resp, body := rt.agy(t, relayRequest{method: http.MethodGet, path: path})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, resp.StatusCode, body)
		}
	}
	quota := antigravityrelay.Quota("ag-a")
	if quota.Credits.Tier == nil || *quota.Credits.Tier != "g1-ultra-tier" {
		t.Fatalf("fetchLicenses tier not captured: %+v", quota.Credits)
	}
	if len(quota.Summary.Groups) != 1 || quota.Summary.Groups[0].DisplayName != "Claude" {
		t.Fatalf("fetchQuotaStatus summary not captured: %+v", quota.Summary)
	}

	// Turn 1 on v1alpha:streamGenerateContent?alt=sse (no top-level "model", resolved via fetchConfig!).
	turn1Body := `{"aicode":{"experience":"exp-claude-prod"},"contents":[{"role":"user","parts":[{"text":"hello"}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","model_enum":"MODEL_PLACEHOLDER_M35","request_id":"` + rawTraj + `-0"}}`
	resp, _ := rt.agy(t, relayRequest{
		path:   "/agy/v1a/v1alpha:streamGenerateContent?alt=sse",
		body:   turn1Body,
		header: http.Header{"X-Aicode-Trajectory-Id": {rawTraj}, "X-Aicode-Request-Id": {rawTraj + "-0"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v1alpha turn 1 status = %d", resp.StatusCode)
	}

	// Turn 2 hits quota on A -> fails over to B; Claude thought:true block with sigClaudeA MUST be dropped (not Gemini sentinel!).
	turn2Body := `{"aicode":{"experience":"exp-claude-prod"},"contents":[{"role":"user","parts":[{"text":"hello"}]},{"role":"model","parts":[{"thought":true,"text":"private reasoning","thoughtSignature":"` + sigClaudeA + `"},{"text":"answer 1"}]},{"role":"user","parts":[{"text":"follow up"}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","model_enum":"MODEL_PLACEHOLDER_M35","request_id":"` + rawTraj + `-1"}}`
	resp, body := rt.agy(t, relayRequest{
		path:   "/agy/v1a/v1alpha:streamGenerateContent?alt=sse",
		body:   turn2Body,
		header: http.Header{"X-Aicode-Trajectory-Id": {rawTraj}, "X-Aicode-Request-Id": {rawTraj + "-1"}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "answer 2 from B") {
		t.Fatalf("v1alpha turn 2 failover = %d %s", resp.StatusCode, body)
	}
	calls := upstream.snapshot()
	callB := calls[len(calls)-1]
	if callB.Token != "token-2" {
		t.Fatalf("v1alpha turn 2 went to %s, want token-2", callB.Token)
	}
	if strings.Contains(callB.Body, sigClaudeA) || strings.Contains(callB.Body, "private reasoning") {
		t.Fatalf("foreign Claude thinking block was not dropped on failover: %s", callB.Body)
	}
	if strings.Contains(callB.Body, "skip_thought_signature_validator") {
		t.Fatalf("Gemini bypass sentinel was wrongly injected into a Claude v1alpha request: %s", callB.Body)
	}
	if !strings.Contains(callB.Body, "answer 1") {
		t.Fatalf("non-thinking text part was wrongly dropped: %s", callB.Body)
	}
	trajB := ojson.Get(callB.Body, "labels.trajectory_id").String()
	if trajB == "" || trajB == rawTraj {
		t.Fatalf("v1alpha labels.trajectory_id was not remapped: %s", callB.Body)
	}
	if callB.Header.Get("X-Aicode-Trajectory-Id") != trajB || callB.Header.Get("X-Aicode-Request-Id") != trajB+"-1" {
		t.Fatalf("X-Aicode headers were not remapped to %s: traj=%q req=%q", trajB, callB.Header.Get("X-Aicode-Trajectory-Id"), callB.Header.Get("X-Aicode-Request-Id"))
	}
	if ojson.Get(callB.Body, "sessionId").String() == rawSessionID {
		t.Fatalf("v1alpha top-level sessionId was not remapped: %s", callB.Body)
	}
}

func TestAntigravityRelayPersistsAffinityRemapsAndBanTombstonesAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kv.db")
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("ConfigureLocal: %v", err)
	}
	t.Cleanup(func() {
		_ = kvstore.ShutdownLocal()
		antigravityrelay.ResetQuotaForTest()
		cache.ClearAntigravityCredentialSignatures()
	})
	cache.ClearAntigravityCredentialSignatures()

	const (
		cascQuota  = "c1111111-1111-4111-8111-111111111111"
		trajQuota  = "d1111111-1111-4111-8111-111111111111"
		cascBanned = "c2222222-2222-4222-8222-222222222222"
		trajBanned = "d2222222-2222-4222-8222-222222222222"
		sigA       = "sig-persist-A-opaque-payload-00000000000000000000000000000000001"
		sigB       = "sig-persist-B-opaque-payload-00000000000000000000000000000000002"
	)

	var mu sync.Mutex
	failQuotaOnA := false
	banOnC := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		fq := failQuotaOnA
		bc := banOnC
		mu.Unlock()
		if call.Token == "token-a" && fq {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Quota exhausted","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"3600s"}]}}`)
			return
		}
		if call.Token == "token-c" && bc {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, relayTOSViolationBody)
			return
		}
		sig := sigA
		if call.Token == "token-b" {
			sig = sigB
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"tool","args":{}},"thoughtSignature":"`+sig+`"}]}}]}}`)
	})

	credA := withPriority(relayCredential("ag-a", "a@example.com", "token-a"), "10")
	credB := withPriority(relayCredential("ag-b", "b@example.com", "token-b"), "5")
	credC := withPriority(relayCredential("ag-c", "c@example.com", "token-c"), "1")
	rt1 := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB, credC}})

	// Session 1 starts on A, then fails over to B on QUOTA_EXHAUSTED.
	s1Turn1 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"sessionId":"` + helps.HashAntigravitySessionID([]byte(cascQuota)) + `","labels":{"cascade_id":"` + cascQuota + `","root_cascade_id":"` + cascQuota + `","trajectory_id":"` + trajQuota + `","request_id":"` + trajQuota + `-0"}}}`
	resp, _ := rt1.agy(t, relayRequest{path: "/agy/sess-quota/v1internal:generateContent", body: s1Turn1})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("s1 turn 1 = %d", resp.StatusCode)
	}
	mu.Lock()
	failQuotaOnA = true
	mu.Unlock()
	s1Turn2 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"tool","args":{}},"thoughtSignature":"` + sigA + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"tool","response":{}}}]}],"sessionId":"` + helps.HashAntigravitySessionID([]byte(cascQuota)) + `","labels":{"cascade_id":"` + cascQuota + `","root_cascade_id":"` + cascQuota + `","trajectory_id":"` + trajQuota + `","request_id":"` + trajQuota + `-1"}}}`
	resp, _ = rt1.agy(t, relayRequest{path: "/agy/sess-quota/v1internal:generateContent", body: s1Turn2})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("s1 turn 2 failover = %d", resp.StatusCode)
	}
	calls := upstream.snapshot()
	callB2 := calls[len(calls)-1]
	if callB2.Token != "token-b" {
		t.Fatalf("s1 turn 2 token = %s, want token-b", callB2.Token)
	}
	cascBBeforeRestart := ojson.Get(callB2.Body, "request.labels.cascade_id").String()

	// Session 2 gets TOS_VIOLATION on C (pin C temporarily by exhausting A and B or giving C its own session).
	// Register a dedicated fixture call on credC by using a new instance when credC is picked:
	// First make A available again and give C highest priority on a fresh call, or just trigger TOS directly on C via pin.
	mu.Lock()
	banOnC = true
	mu.Unlock()
	rt1.cfg.Antigravity.Relay.Credential = "ag-c"
	s2BanBody := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"bad"}]}],"sessionId":"` + helps.HashAntigravitySessionID([]byte(cascBanned)) + `","labels":{"cascade_id":"` + cascBanned + `","root_cascade_id":"` + cascBanned + `","trajectory_id":"` + trajBanned + `","request_id":"` + trajBanned + `-0"}}}`
	resp, _ = rt1.agy(t, relayRequest{path: "/agy/sess-banned/v1internal:generateContent", body: s2BanBody})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("s2 ban status = %d, want 403", resp.StatusCode)
	}
	savedCredC, _ := rt1.manager.GetByID("ag-c")
	savedCredC = savedCredC.Clone()
	rt1.cfg.Antigravity.Relay.Credential = ""

	// Simulate a FULL PROXY RESTART: wipe all in-memory caches, close and reopen kv.db, build brand-new Server/Manager.
	antigravityrelay.ResetQuotaForTest()
	cache.ClearAntigravityCredentialSignatures()
	if err := kvstore.ShutdownLocal(); err != nil {
		t.Fatalf("ShutdownLocal: %v", err)
	}
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("reopen ConfigureLocal: %v", err)
	}

	mu.Lock()
	failQuotaOnA = false
	mu.Unlock()
	credA2 := withPriority(relayCredential("ag-a", "a@example.com", "token-a"), "10")
	credB2 := withPriority(relayCredential("ag-b", "b@example.com", "token-b"), "5")
	rt2 := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA2, credB2, savedCredC}})

	// 1. After restart, Session 1 MUST stay on Account B (not bounce back to higher-priority Account A!),
	// keep the exact same remapped cascade_id, scrub sigA, and preserve sigB!
	s1Turn3 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"tool","args":{}},"thoughtSignature":"` + sigA + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"tool","response":{}}}]},{"role":"model","parts":[{"functionCall":{"name":"tool","args":{}},"thoughtSignature":"` + sigB + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"tool","response":{}}}]}],"sessionId":"` + helps.HashAntigravitySessionID([]byte(cascQuota)) + `","labels":{"cascade_id":"` + cascQuota + `","root_cascade_id":"` + cascQuota + `","trajectory_id":"` + trajQuota + `","request_id":"` + trajQuota + `-2"}}}`
	resp, body := rt2.agy(t, relayRequest{path: "/agy/sess-quota/v1internal:generateContent", body: s1Turn3})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("s1 turn 3 after restart = %d %s", resp.StatusCode, body)
	}
	calls = upstream.snapshot()
	callB3 := calls[len(calls)-1]
	if callB3.Token != "token-b" {
		t.Fatalf("after restart s1 bounced to %s, want persisted token-b", callB3.Token)
	}
	if gotCasc := ojson.Get(callB3.Body, "request.labels.cascade_id").String(); gotCasc != cascBBeforeRestart {
		t.Fatalf("after restart cascade_id = %q, want persisted %q", gotCasc, cascBBeforeRestart)
	}
	if strings.Contains(callB3.Body, sigA) {
		t.Fatalf("after restart foreign sigA leaked to Account B: %s", callB3.Body)
	}
	if !strings.Contains(callB3.Body, sigB) {
		t.Fatalf("after restart Account B's own persisted sigB was wrongly scrubbed: %s", callB3.Body)
	}

	// 2. After restart, Session 2 (same instance) MUST still be refused locally with Google's TOS message!
	callsBefore := len(upstream.snapshot())
	resp, body = rt2.agy(t, relayRequest{path: "/agy/sess-banned/v1internal:generateContent", body: s2BanBody})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "TOS_VIOLATION") || !strings.Contains(body, "https://support.google.com/appeal") {
		t.Fatalf("banned session after proxy restart = %d %s, want 403 TOS_VIOLATION", resp.StatusCode, body)
	}

	// 3. Even a BRAND NEW agy process (/agy/brand-new-instance) resuming the banned cascade_id MUST be refused locally!
	resp, body = rt2.agy(t, relayRequest{path: "/agy/brand-new-instance/v1internal:generateContent", body: s2BanBody})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "TOS_VIOLATION") {
		t.Fatalf("resumed banned cascade on new instance = %d %s, want 403 TOS_VIOLATION", resp.StatusCode, body)
	}
	if len(upstream.snapshot()) != callsBefore {
		t.Fatalf("banned session hit upstream %d times after restart, want 0", len(upstream.snapshot())-callsBefore)
	}

	// 4. Operator re-enables credC -> refusal lifts automatically!
	mu.Lock()
	banOnC = false
	mu.Unlock()
	reEnabled, _ := rt2.manager.GetByID("ag-c")
	reEnabled = reEnabled.Clone()
	reEnabled.Disabled = false
	reEnabled.Status = auth.StatusActive
	reEnabled.StatusMessage = ""
	reEnabled.Unavailable = false
	reEnabled.LastError = nil
	auth.ClearTerminalAccountState(reEnabled)
	if _, errUpd := rt2.manager.Update(context.Background(), reEnabled); errUpd != nil {
		t.Fatalf("re-enable ag-c: %v", errUpd)
	}
	resp, body = rt2.agy(t, relayRequest{path: "/agy/sess-banned/v1internal:generateContent", body: s2BanBody})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session after operator re-enable = %d %s, want 200", resp.StatusCode, body)
	}
}

func TestAntigravityRelayRemapsAndScrubsExternalCutoverConversation(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)

	const (
		extCascade = "e1111111-1111-4111-8111-111111111111"
		extTraj    = "e2222222-2222-4222-8222-222222222222"
		extExec    = "e3333333-3333-4333-8333-333333333333"
		extSig     = "sig-from-direct-google-before-cutover-000000000000000000000000001"
	)
	extSessionID := helps.HashAntigravitySessionID([]byte(extCascade))

	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{relayCredential("ag-a", "a@example.com", "token-a")},
	})

	// Resumed conversation from outside the proxy: carries prior model turn + unverified signature + last_execution_id.
	body := `{"requestId":"agent/` + extCascade + `/9000/` + extTraj + `/5","model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"old"}]},{"role":"model","parts":[{"functionCall":{"name":"ls","args":{}},"thoughtSignature":"` + extSig + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"ls","response":{}}}]}],"sessionId":"` + extSessionID + `","labels":{"cascade_id":"` + extCascade + `","root_cascade_id":"` + extCascade + `","trajectory_id":"` + extTraj + `","last_execution_id":"` + extExec + `","request_id":"` + extTraj + `-5"}}}`
	resp, got := rt.agy(t, relayRequest{path: "/agy/cutover/v1internal:generateContent", body: body})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cutover status = %d %s", resp.StatusCode, got)
	}
	calls := upstream.snapshot()
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	sent := calls[0].Body
	if strings.Contains(sent, extSig) || strings.Contains(sent, extCascade) || strings.Contains(sent, extTraj) || strings.Contains(sent, extExec) || strings.Contains(sent, extSessionID) {
		t.Fatalf("external cutover IDs or signature leaked to pooled account: %s", sent)
	}
	if ojson.Get(sent, "request.contents.1.parts.0.thoughtSignature").String() != "skip_thought_signature_validator" {
		t.Fatalf("unverified functionCall signature was not replaced with bypass sentinel: %s", sent)
	}
}

func TestAntigravityRelayFingerprint429AndPayment402NeverFailOverAndBreakerBlocksControlPlane(t *testing.T) {
	t.Run("fingerprint_429_never_rotates_even_when_stop_flag_off", func(t *testing.T) {
		upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
			if call.Token == "token-1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`)
				return
			}
			answerOK(w, call)
		})
		credA := withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10")
		credB := withPriority(relayCredential("ag-2", "two@example.com", "token-2"), "1")
		rt := newRelayFixture(t, upstream, relayFixtureOptions{
			credentials: []*auth.Auth{credA, credB},
			configure: func(cfg *proxyconfig.Config) {
				cfg.Antigravity.RiskGuards.StopOnFingerprint429 = false
			},
		})
		resp, _ := rt.agy(t, relayRequest{path: "/agy/fp/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", resp.StatusCode)
		}
		if got := upstream.tokens(); len(got) != 1 || got[0] != "token-1" {
			t.Fatalf("fingerprint 429 rotated to sibling: tokens=%v", got)
		}
	})

	t.Run("payment_402_stops_without_failover", func(t *testing.T) {
		upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
			if call.Token == "token-1" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = io.WriteString(w, `{"error":{"code":402,"message":"Billing account disabled.","status":"FAILED_PRECONDITION"}}`)
				return
			}
			answerOK(w, call)
		})
		credA := withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10")
		credB := withPriority(relayCredential("ag-2", "two@example.com", "token-2"), "1")
		rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB}})
		resp, _ := rt.agy(t, relayRequest{path: "/agy/pay/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("status = %d, want 402", resp.StatusCode)
		}
		if got := upstream.tokens(); len(got) != 1 || got[0] != "token-1" {
			t.Fatalf("402 rotated to sibling: tokens=%v", got)
		}
	})

	t.Run("network_breaker_blocks_control_plane_without_outage_loop", func(t *testing.T) {
		restoreTiming := auth.SetOutageGateTimingForTest(5*time.Millisecond, 20*time.Millisecond)
		t.Cleanup(restoreTiming)

		upstream := newFakeCloudCode(t, nil)
		rt := newRelayFixture(t, upstream, relayFixtureOptions{
			credentials: []*auth.Auth{relayCredential("ag-1", "one@example.com", "token-1")},
			configure: func(cfg *proxyconfig.Config) {
				cfg.Antigravity.RiskGuards.NetworkBreaker.Enabled = true
			},
		})
		riskguard.DefaultBreaker().RecordTerminal(
			riskguard.NetworkHash(""),
			"cred-hash",
			riskguard.ClassTOSViolation,
			riskguard.BreakerSettings{Enabled: true, Quarantine: 30 * time.Minute},
		)
		for _, req := range []relayRequest{
			{path: "/agy/q/v1internal:loadCodeAssist", body: `{}`},
			{method: http.MethodGet, path: "/agy/q/v1alpha:fetchConfig"},
			{method: http.MethodGet, path: "/agy/q/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"},
		} {
			resp, body := rt.agy(t, req)
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("%s under quarantine = %d %s, want 503", req.path, resp.StatusCode, body)
			}
		}
		if got := len(upstream.snapshot()); got != 0 {
			t.Fatalf("quarantined relay made %d upstream control-plane calls, want 0", got)
		}
	})
}

func TestAntigravityRelayAICodeScopeCooldownAnd401RefreshRetry(t *testing.T) {
	t.Run("scope_missing_returns_local_403_without_leaking_broad_token", func(t *testing.T) {
		var tokenHits atomic.Int32
		tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_scope","error_description":"Some requested scopes were invalid"}`)
		}))
		defer tokenServer.Close()
		tokenURL, _ := url.Parse(tokenServer.URL)
		transport := &relayGoogleTransport{tokenURL: tokenURL}

		upstream := newFakeCloudCode(t, nil)
		cred := relayCredential("ag-noscope", "noscope@example.com", "broad-access-token")
		cred.Metadata["refresh_token"] = "rt-no-aicode-scope"
		rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{cred}, transport: transport})

		resp, body := rt.agy(t, relayRequest{method: http.MethodGet, path: "/agy/s1/v1alpha:fetchConfig"})
		if resp.StatusCode != http.StatusForbidden || ojson.Get(body, "error.details.0.reason").String() != "ACCESS_TOKEN_SCOPE_INSUFFICIENT" {
			t.Fatalf("missing scope answer = %d %s, want clean 403 ACCESS_TOKEN_SCOPE_INSUFFICIENT", resp.StatusCode, body)
		}
		if got := len(upstream.snapshot()); got != 0 {
			t.Fatalf("broad token leaked to aicode upstream (%d calls), want 0", got)
		}
	})

	t.Run("v1alpha_401_force_refreshes_aicode_token_and_retries_once", func(t *testing.T) {
		var mints atomic.Int32
		tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = io.WriteString(w, `{"access_token":"aicode-stale","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/aicode"}`)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"aicode-fresh","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/aicode"}`)
		}))
		defer tokenServer.Close()
		tokenURL, _ := url.Parse(tokenServer.URL)
		transport := &relayGoogleTransport{tokenURL: tokenURL}

		upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
			if call.Token == "aicode-stale" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":{"code":401,"message":"Invalid Credentials","status":"UNAUTHENTICATED"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"availableExperiences":[]}`)
		})
		cred := relayCredential("ag-aicode401", "aicode401@example.com", "broad-token")
		cred.Metadata["refresh_token"] = "rt-aicode-401"
		rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{cred}, transport: transport})

		resp, body := rt.agy(t, relayRequest{method: http.MethodGet, path: "/agy/s2/v1alpha:fetchConfig"})
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "availableExperiences") {
			t.Fatalf("v1alpha 401 retry answer = %d %s, want 200", resp.StatusCode, body)
		}
		if got := upstream.tokens(); len(got) != 2 || got[0] != "aicode-stale" || got[1] != "aicode-fresh" {
			t.Fatalf("upstream tokens = %v, want [aicode-stale aicode-fresh]", got)
		}
	})
}

func TestAntigravityRelayRecoveryBackToOriginalAccount(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)

	const (
		rawCascade = "91111111-1111-4111-8111-111111111111"
		rawTraj    = "92222222-2222-4222-8222-222222222222"
		sigA1      = "sig-aba-A-turn1-opaque-payload-000000000000000000000000000000001"
		sigB2      = "sig-aba-B-turn2-opaque-payload-000000000000000000000000000000002"
	)
	rawSessionID := helps.HashAntigravitySessionID([]byte(rawCascade))

	var mu sync.Mutex
	failQuotaOn := ""
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		fq := failQuotaOn
		mu.Unlock()
		if call.Token == fq {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Quota exhausted","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"10s"}]}}`)
			return
		}
		sig := sigA1
		if call.Token == "token-b" {
			sig = sigB2
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"fn","args":{}},"thoughtSignature":"`+sig+`"}]}}]}}`)
	})

	credA := withPriority(relayCredential("ag-a", "a@example.com", "token-a"), "10")
	credB := withPriority(relayCredential("ag-b", "b@example.com", "token-b"), "1")
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB}})

	// Turn 1 on A: owns rawCascade, rawTraj, rawSessionID and sigA1.
	t1 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"t1"}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","request_id":"` + rawTraj + `-0"}}}`
	if resp, _ := rt.agy(t, relayRequest{path: "/agy/aba/v1internal:generateContent", body: t1}); resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 1 status = %d", resp.StatusCode)
	}

	// Turn 2: A hits quota -> moves to B (remapped IDs, sigA1 scrubbed, B emits sigB2).
	mu.Lock()
	failQuotaOn = "token-a"
	mu.Unlock()
	t2 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"t1"}]},{"role":"model","parts":[{"functionCall":{"name":"fn","args":{}},"thoughtSignature":"` + sigA1 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"fn","response":{}}}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","request_id":"` + rawTraj + `-1"}}}`
	if resp, _ := rt.agy(t, relayRequest{path: "/agy/aba/v1internal:generateContent", body: t2}); resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 2 status = %d", resp.StatusCode)
	}

	// Simulate A's quota having recovered and B now hitting quota -> moves back A -> B -> A!
	rt.manager.MarkResult(context.Background(), auth.Result{
		AuthID:   "ag-a",
		Provider: "antigravity",
		Model:    relayModel,
		Success:  true,
	})
	mu.Lock()
	failQuotaOn = "token-b"
	mu.Unlock()

	t3 := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"t1"}]},{"role":"model","parts":[{"functionCall":{"name":"fn","args":{}},"thoughtSignature":"` + sigA1 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"fn","response":{}}}]},{"role":"model","parts":[{"functionCall":{"name":"fn","args":{}},"thoughtSignature":"` + sigB2 + `"}]},{"role":"user","parts":[{"functionResponse":{"name":"fn","response":{}}}]}],"sessionId":"` + rawSessionID + `","labels":{"cascade_id":"` + rawCascade + `","root_cascade_id":"` + rawCascade + `","trajectory_id":"` + rawTraj + `","request_id":"` + rawTraj + `-2"}}}`
	if resp, body := rt.agy(t, relayRequest{path: "/agy/aba/v1internal:generateContent", body: t3}); resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 3 A->B->A status = %d %s", resp.StatusCode, body)
	}
	calls := upstream.snapshot()
	callA3 := calls[len(calls)-1]
	if callA3.Token != "token-a" {
		t.Fatalf("turn 3 token = %s, want token-a", callA3.Token)
	}
	// Account A recovers its own original cascade_id, trajectory_id, sessionId, and sigA1,
	// while Account B's foreign sigB2 is scrubbed!
	if ojson.Get(callA3.Body, "request.labels.cascade_id").String() != rawCascade ||
		ojson.Get(callA3.Body, "request.labels.trajectory_id").String() != rawTraj ||
		ojson.Get(callA3.Body, "request.sessionId").String() != rawSessionID {
		t.Fatalf("Account A did not recover its own IDs: %s", callA3.Body)
	}
	if !strings.Contains(callA3.Body, sigA1) {
		t.Fatalf("Account A's own sigA1 was wrongly scrubbed: %s", callA3.Body)
	}
	if strings.Contains(callA3.Body, sigB2) {
		t.Fatalf("Account B's foreign sigB2 leaked back to Account A: %s", callA3.Body)
	}
}

func TestAntigravityRelaySameAccountForkPreservesPrefixAndCrossAccountIsolates(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		cache.ClearAntigravityCredentialSignatures()
		antigravityrelay.ResetIsolationForTest()
	})

	const (
		convA  = "f1111111-1111-4111-8111-111111111111"
		trajA  = "f1111111-1111-4111-8111-111111111112"
		execA1 = "f1111111-1111-4111-8111-111111111113"
		sigA1  = "sig-e2e-fork-A-turn1-opaque-payload-00000000000000000000000000001"

		convB  = "f2222222-2222-4222-8222-222222222221"
		trajB  = "f2222222-2222-4222-8222-222222222222"
		execB1 = "f2222222-2222-4222-8222-222222222223"
		sigB1  = "sig-e2e-fork-B-turn1-opaque-payload-00000000000000000000000000002"

		convC = "f3333333-3333-4333-8333-333333333331"
		trajC = "f3333333-3333-4333-8333-333333333332"

		convD = "f4444444-4444-4444-8444-444444444441"
		trajD = "f4444444-4444-4444-8444-444444444442"
	)

	var mu sync.Mutex
	exhaustA := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		blockA := exhaustA
		mu.Unlock()
		if call.Token == "token-a" && blockA {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Quota exhausted","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"3600s"}]}}`)
			return
		}
		sig := sigA1
		if ojson.Get(call.Body, "request.labels.cascade_id").String() == convB {
			sig = sigB1
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ok\",\"thoughtSignature\":\""+sig+"\"}]},\"finishReason\":\"STOP\"}]}}\n\n")
	})

	credA := withPriority(relayCredential("ag-a", "a@example.com", "token-a"), "10")
	credB := withPriority(relayCredential("ag-b", "b@example.com", "token-b"), "1")
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credA, credB}})

	makeBody := func(cid, traj, forkSource, lastExec, sig string) string {
		sid := helps.HashAntigravitySessionID([]byte(cid))
		sys := `<identity>sys</identity>\n<user_information>\nConversation ID: ` + cid + `\nArtifact Directory Path: /home/u/.gemini/brain/` + cid + `\n</user_information>`
		labels := `"cascade_id":"` + cid + `","root_cascade_id":"` + cid + `","trajectory_id":"` + traj + `","request_id":"` + traj + `-1"`
		if forkSource != "" {
			labels += `,"fork_source_cascade_id":"` + forkSource + `","fork_boundary_step_index":"3"`
		}
		if lastExec != "" {
			labels += `,"last_execution_id":"` + lastExec + `"`
		}
		contents := `[{"role":"user","parts":[{"text":"hi"}]}]`
		if sig != "" {
			contents = `[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"text":"ok","thoughtSignature":"` + sig + `"}]},{"role":"user","parts":[{"text":"continue"}]}]`
		}
		return `{"requestId":"agent/` + cid + `/1000/` + traj + `/1","model":"` + relayModel + `","userAgent":"antigravity","request":{"systemInstruction":{"parts":[{"text":"` + sys + `"}]},"contents":` + contents + `,"sessionId":"` + sid + `","labels":{` + labels + `}}}`
	}

	// 1. Parent A Turn 1 on Account A (instance "parent-inst").
	parentBody := makeBody(convA, trajA, "", "", "")
	if resp, body := rt.agy(t, relayRequest{path: "/agy/parent-inst/v1internal:streamGenerateContent?alt=sse", body: parentBody}); resp.StatusCode != http.StatusOK {
		t.Fatalf("parent Turn 1 status = %d %s", resp.StatusCode, body)
	}
	calls := upstream.snapshot()
	if got := calls[len(calls)-1]; got.Token != "token-a" || got.Body != parentBody {
		t.Fatalf("parent Turn 1 unexpectedly modified: token=%s", got.Token)
	}

	// 2. Fork B Step 1 on Account A via a new agy subprocess instance preferring a@example.com.
	forkB1 := makeBody(convB, trajB, convA, execA1, sigA1)
	if resp, body := rt.agy(t, relayRequest{path: "/agy/fork-inst/account/a@example.com/v1internal:streamGenerateContent?alt=sse", body: forkB1}); resp.StatusCode != http.StatusOK {
		t.Fatalf("fork B Step 1 status = %d %s", resp.StatusCode, body)
	}
	calls = upstream.snapshot()
	callB1 := calls[len(calls)-1]
	if callB1.Token != "token-a" {
		t.Fatalf("fork B Step 1 routed to %s, want token-a", callB1.Token)
	}
	if ojson.Get(callB1.Body, "request.labels.cascade_id").String() != convB ||
		ojson.Get(callB1.Body, "request.labels.fork_source_cascade_id").String() != convA ||
		ojson.Get(callB1.Body, "request.sessionId").String() != helps.HashAntigravitySessionID([]byte(convB)) {
		t.Fatalf("fork B Step 1 IDs were unexpectedly altered: %s", callB1.Body)
	}
	sysB1 := ojson.Get(callB1.Body, "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(sysB1, "Conversation ID: "+convA) || !strings.Contains(sysB1, "/home/u/.gemini/brain/"+convA) {
		t.Fatalf("fork B Step 1 systemInstruction not rewritten to convA: %s", sysB1)
	}
	if !strings.Contains(callB1.Body, sigA1) {
		t.Fatalf("fork B Step 1 wrongly scrubbed same-account sigA1")
	}

	// 3. Nested Fork C of Fork B on Account A (another new subprocess instance):
	//    must canonicalize systemInstruction all the way to root convA!
	forkC1 := makeBody(convC, trajC, convB, execB1, sigB1)
	if resp, body := rt.agy(t, relayRequest{path: "/agy/nested-inst/account/a@example.com/v1internal:streamGenerateContent?alt=sse", body: forkC1}); resp.StatusCode != http.StatusOK {
		t.Fatalf("nested fork C Step 1 status = %d %s", resp.StatusCode, body)
	}
	calls = upstream.snapshot()
	callC1 := calls[len(calls)-1]
	if callC1.Token != "token-a" {
		t.Fatalf("nested fork C routed to %s, want token-a", callC1.Token)
	}
	sysC1 := ojson.Get(callC1.Body, "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(sysC1, "Conversation ID: "+convA) || !strings.Contains(sysC1, "/home/u/.gemini/brain/"+convA) {
		t.Fatalf("nested fork C systemInstruction did not resolve to root convA: %s", sysC1)
	}
	if ojson.Get(callC1.Body, "request.labels.cascade_id").String() != convC ||
		ojson.Get(callC1.Body, "request.labels.fork_source_cascade_id").String() != convB {
		t.Fatalf("nested fork C labels altered: %s", callC1.Body)
	}

	// 4. Cross-account Fork D of Parent A when Account A hits 429 and fails over to Account B:
	//    must isolate fork_source_cascade_id & cascade_id, scrub sigA1, and NOT inject convA into systemInstruction.
	mu.Lock()
	exhaustA = true
	mu.Unlock()
	forkD1 := makeBody(convD, trajD, convA, execA1, sigA1)
	if resp, body := rt.agy(t, relayRequest{path: "/agy/xacct-fork/account/a@example.com/v1internal:streamGenerateContent?alt=sse", body: forkD1}); resp.StatusCode != http.StatusOK {
		t.Fatalf("cross-account fork D status = %d %s", resp.StatusCode, body)
	}
	calls = upstream.snapshot()
	callD1 := calls[len(calls)-1]
	if callD1.Token != "token-b" {
		t.Fatalf("cross-account fork D routed to %s, want token-b", callD1.Token)
	}
	if ojson.Get(callD1.Body, "request.labels.cascade_id").String() == convD {
		t.Fatalf("cross-account fork D did not remap cascade_id: %s", callD1.Body)
	}
	if ojson.Get(callD1.Body, "request.labels.fork_source_cascade_id").String() == convA {
		t.Fatalf("cross-account fork D leaked Account A's fork_source_cascade_id: %s", callD1.Body)
	}
	if strings.Contains(callD1.Body, sigA1) {
		t.Fatalf("cross-account fork D leaked Account A's sigA1: %s", callD1.Body)
	}
	if strings.Contains(ojson.Get(callD1.Body, "request.systemInstruction.parts.0.text").String(), convA) {
		t.Fatalf("cross-account fork D leaked Account A's convA into systemInstruction: %s", callD1.Body)
	}
}
