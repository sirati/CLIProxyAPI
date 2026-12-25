package helps

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/cache"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

func TestRelayErrorFrame(t *testing.T) {
	const frame = `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`
	const nestedFrame = `{"response":{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument."}}}`
	const arrayWrapped = `[{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array wrapped"}}]`
	const arrayUnwrapped = `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array wrapped"}}`
	multilineSSE := strings.Join([]string{
		`data: {"response":{"candidates":[]}}`,
		"",
		`data: {`,
		`data:   "error": {`,
		`data:     "code": 400,`,
		`data:     "status": "INVALID_ARGUMENT",`,
		`data:     "message": "multiline invalid argument"`,
		`data:   }`,
		`data: }`,
		"",
	}, "\n")
	rawTrailingSSE := "data: {\"response\":{}}\n\n{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"raw trailing\"}}\n"
	flatEventSSE := "data: {\"response\":{}}\n\nevent: error\ndata: {\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"flat rpc error\"}\n\n"
	for _, tc := range []struct {
		name   string
		body   string
		stream bool
		want   string
	}{
		{"json error", frame, false, frame},
		{"json nested response error", nestedFrame, false, nestedFrame},
		{"json array wrapped error", arrayWrapped, false, arrayUnwrapped},
		{"json answer", `{"response":{"candidates":[]}}`, false, ""},
		{"json null error", `{"error":null,"response":{}}`, false, ""},
		{"stream error after text", "data: {\"response\":{}}\n\ndata: " + frame + "\n\n", true, frame},
		{"stream nested response error", "data: {\"response\":{}}\n\ndata: " + nestedFrame + "\n\n", true, nestedFrame},
		{"stream array wrapped error", "data: {\"response\":{}}\n\ndata: " + arrayWrapped + "\n\n", true, arrayUnwrapped},
		{"stream raw trailing json error", rawTrailingSSE, true, `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"raw trailing"}}`},
		{"stream flat rpc error event", flatEventSSE, true, `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"flat rpc error"}}`},
		{"stream without error", "data: {\"response\":{}}\n\n", true, ""},
		{"not json", "upstream said no", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(RelayErrorFrame([]byte(tc.body), tc.stream)); got != tc.want {
				t.Fatalf("RelayErrorFrame() = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("stream multiline pretty-printed json error", func(t *testing.T) {
		got := string(RelayErrorFrame([]byte(multilineSSE), true))
		if !strings.Contains(got, `"INVALID_ARGUMENT"`) || !strings.Contains(got, `"multiline invalid argument"`) {
			t.Fatalf("RelayErrorFrame(multiline) = %q, want multiline INVALID_ARGUMENT frame", got)
		}
	})
}

func TestDecodeRelayBody(t *testing.T) {
	const sample = "data: {\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"bad\"}}\n\n"

	t.Run("gzip and x-gzip", func(t *testing.T) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		for _, enc := range []string{"gzip", "x-gzip"} {
			got, ok := DecodeRelayBody(buf.Bytes(), enc)
			if !ok || string(got) != sample {
				t.Fatalf("DecodeRelayBody(%q) = (%q, %v), want (%q, true)", enc, string(got), ok, sample)
			}
		}
	})

	t.Run("truncated flushed gzip preserves flushed frame", func(t *testing.T) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		if err := w.Flush(); err != nil {
			t.Fatalf("gzip Flush() error = %v", err)
		}
		// Intentionally do not close w so the gzip trailer is missing, mimicking
		// a client disconnecting immediately after receiving a flushed SSE error.
		got, ok := DecodeRelayBody(buf.Bytes(), "gzip")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(truncated gzip) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("deflate", func(t *testing.T) {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "deflate")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(deflate) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("brotli", func(t *testing.T) {
		var buf bytes.Buffer
		w := brotli.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "br")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(br) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("zstd", func(t *testing.T) {
		var buf bytes.Buffer
		w, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatalf("zstd.NewWriter error = %v", err)
		}
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "zstd")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(zstd) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})
}

func TestPrepareAntigravityRelayRequestStripsCredits(t *testing.T) {
	ctx := context.Background()

	t.Run("strips v1internal credit fields when disabled", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh","enabledCreditTypes":["GOOGLE_ONE_AI"],"request":{"enabled_credit_types":["GOOGLE_ONE_AI"],"contents":[]}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if !mutated {
			t.Fatal("expected mutated=true when credit fields were stripped")
		}
		got := string(out)
		if strings.Contains(got, "enabledCreditTypes") || strings.Contains(got, "enabled_credit_types") || strings.Contains(got, "GOOGLE_ONE_AI") {
			t.Fatalf("credit fields were not stripped: %s", got)
		}
		if !strings.Contains(got, `"model":"gemini-4-neon-xhigh"`) {
			t.Fatalf("request model lost after stripping: %s", got)
		}
	})

	t.Run("strips v1alpha credit fields when disabled", func(t *testing.T) {
		in := []byte(`{"enabledCredits":["GOOGLE_ONE_AI"],"useAiCredits":true,"request":{"enabled_credits":["GOOGLE_ONE_AI"],"enable_ai_credits":true}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APIAICode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if !mutated {
			t.Fatal("expected mutated=true when v1alpha credit fields were stripped")
		}
		got := string(out)
		for _, forbidden := range []string{"enabledCredits", "enabled_credits", "useAiCredits", "enable_ai_credits", "GOOGLE_ONE_AI"} {
			if strings.Contains(got, forbidden) {
				t.Fatalf("field %q was not stripped: %s", forbidden, got)
			}
		}
	})

	t.Run("preserves credit fields when explicitly allowed", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh","enabledCreditTypes":["GOOGLE_ONE_AI"]}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "generateContent",
			Generate:     true,
			StripCredits: false,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if mutated || string(out) != string(in) {
			t.Fatalf("expected untouched body when StripCredits=false, mutated=%v out=%s", mutated, string(out))
		}
	})

	t.Run("leaves ordinary requests untouched without re-serialization", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh", "request": {"contents": []}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if mutated || string(out) != string(in) {
			t.Fatalf("expected untouched bytes when no credit fields exist, mutated=%v out=%s", mutated, string(out))
		}
	})
}

func TestCompactRelayErrorSummary(t *testing.T) {
	t.Run("extracts only error object and hides sibling candidate text", func(t *testing.T) {
		raw := []byte(`{"response":{"candidates":[{"content":{"parts":[{"text":"SECRET_THINKING_TEXT"}]}}]},"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument.","details":[{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"contents[2]","description":"bad arg"}]}]}}`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" {
			t.Fatalf("rpcStatus = %q, want INVALID_ARGUMENT", rpcStatus)
		}
		if strings.Contains(summary, "SECRET_THINKING_TEXT") {
			t.Fatalf("summary leaked sibling candidate content: %s", summary)
		}
		if !strings.Contains(summary, "fieldViolations") || !strings.Contains(summary, "contents[2]") {
			t.Fatalf("summary dropped error details: %s", summary)
		}
	})

	t.Run("extracts nested response.error object", func(t *testing.T) {
		raw := []byte(`{"response":{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"nested failure"}}}`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" || !strings.Contains(summary, "nested failure") {
			t.Fatalf("unexpected nested extraction: status=%q summary=%q", rpcStatus, summary)
		}
	})

	t.Run("extracts array-wrapped error object", func(t *testing.T) {
		raw := []byte(`[{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array error"}}]`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" || !strings.Contains(summary, "array error") {
			t.Fatalf("unexpected array extraction: status=%q summary=%q", rpcStatus, summary)
		}
	})

	t.Run("truncates oversized payloads cleanly", func(t *testing.T) {
		raw := []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"` + strings.Repeat("a", 500) + `"}}`)
		_, summary := CompactRelayErrorSummary(raw, 64)
		if !strings.HasSuffix(summary, "...(truncated)") || len(summary) > 64+len("...(truncated)") {
			t.Fatalf("unexpected truncation: len=%d summary=%q", len(summary), summary)
		}
	})
}

func TestRewriteAntigravityUserInfoConvID(t *testing.T) {
	const (
		forkID = "22222222-2222-4222-8222-222222222222"
		rootID = "11111111-1111-4111-8111-111111111111"
	)

	t.Run("rewrites only Conversation ID and Artifact Directory Path inside user_information", func(t *testing.T) {
		sys := "<identity>\nConversation ID: " + forkID + "\nArtifact Directory Path: /app/brain/" + forkID + "\n</identity>\n" +
			"<user_information>\n" +
			"The USER's OS version is linux.\n" +
			"App Data Directory: /home/u/.gemini/antigravity-cli\n" +
			"Conversation ID: " + forkID + "\n" +
			"Artifact Directory Path: /home/u/.gemini/antigravity-cli/brain/" + forkID + "\n" +
			"</user_information>\n" +
			"<footer_note>Conversation ID: " + forkID + "</footer_note>"

		got, changed := rewriteAntigravityUserInfoConvID(sys, forkID, rootID)
		if !changed {
			t.Fatal("expected changed=true")
		}
		want := "<identity>\nConversation ID: " + forkID + "\nArtifact Directory Path: /app/brain/" + forkID + "\n</identity>\n" +
			"<user_information>\n" +
			"The USER's OS version is linux.\n" +
			"App Data Directory: /home/u/.gemini/antigravity-cli\n" +
			"Conversation ID: " + rootID + "\n" +
			"Artifact Directory Path: /home/u/.gemini/antigravity-cli/brain/" + rootID + "\n" +
			"</user_information>\n" +
			"<footer_note>Conversation ID: " + forkID + "</footer_note>"
		if got != want {
			t.Fatalf("rewritten text mismatch:\ngot:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("handles Windows CRLF and backslash artifact paths", func(t *testing.T) {
		sys := "<user_information>\r\nConversation ID: " + forkID + "\r\nArtifact Directory Path: C:\\Users\\u\\.gemini\\brain\\" + forkID + "\r\n</user_information>"
		got, changed := rewriteAntigravityUserInfoConvID(sys, forkID, rootID)
		if !changed {
			t.Fatal("expected changed=true")
		}
		want := "<user_information>\r\nConversation ID: " + rootID + "\r\nArtifact Directory Path: C:\\Users\\u\\.gemini\\brain\\" + rootID + "\r\n</user_information>"
		if got != want {
			t.Fatalf("rewritten CRLF text mismatch:\ngot:  %q\nwant: %q", got, want)
		}
	})

	t.Run("no-op when Conversation ID does not match rawConvID", func(t *testing.T) {
		other := "33333333-3333-4333-8333-333333333333"
		sys := "<user_information>\nConversation ID: " + other + "\nArtifact Directory Path: /app/brain/" + other + "\n</user_information>"
		got, changed := rewriteAntigravityUserInfoConvID(sys, forkID, rootID)
		if changed || got != sys {
			t.Fatalf("expected no-op, got changed=%v text=%q", changed, got)
		}
	})

	t.Run("skips earlier quoted user_information example in rules and rewrites real block", func(t *testing.T) {
		sys := "<user_rules>Example: <user_information>Conversation ID: example</user_information></user_rules>\n" +
			"<user_information>\nConversation ID: " + forkID + "\nArtifact Directory Path: /app/brain/" + forkID + "\n</user_information>"
		got, changed := rewriteAntigravityUserInfoConvID(sys, forkID, rootID)
		if !changed {
			t.Fatal("expected changed=true")
		}
		want := "<user_rules>Example: <user_information>Conversation ID: example</user_information></user_rules>\n" +
			"<user_information>\nConversation ID: " + rootID + "\nArtifact Directory Path: /app/brain/" + rootID + "\n</user_information>"
		if got != want {
			t.Fatalf("rewritten text mismatch:\ngot:\n%s\nwant:\n%s", got, want)
		}
	})
}

func TestPrepareAntigravityRelayRequestForkPrefixPreservationAndIsolation(t *testing.T) {
	ctx := context.Background()
	cache.ClearAntigravityCredentialSignatures()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		cache.ClearAntigravityCredentialSignatures()
		antigravityrelay.ResetIsolationForTest()
	})

	dbPath := filepath.Join(t.TempDir(), "fork-prefix.db")
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatalf("ShutdownLocal() error = %v", errShutdown)
	}
	if errCfg := kvstore.ConfigureLocal(true, dbPath); errCfg != nil {
		t.Fatalf("ConfigureLocal() error = %v", errCfg)
	}
	t.Cleanup(func() {
		_ = kvstore.ShutdownLocal()
	})

	const (
		scopeA = "antigravity:account-a"
		scopeB = "antigravity:account-b"
		model  = "gemini-4-neon-xhigh"

		convA  = "10000000-0000-4000-8000-000000000001"
		trajA  = "10000000-0000-4000-8000-000000000011"
		sigA1  = "sig-fork-A-turn1-opaque-payload-000000000000000000000000000000001"
		execA1 = "10000000-0000-4000-8000-000000000111"

		convB  = "20000000-0000-4000-8000-000000000002"
		trajB  = "20000000-0000-4000-8000-000000000022"
		sigB1  = "sig-fork-B-turn1-opaque-payload-000000000000000000000000000000002"
		execB1 = "20000000-0000-4000-8000-000000000222"

		convC = "30000000-0000-4000-8000-000000000003"
		trajC = "30000000-0000-4000-8000-000000000033"

		convExt    = "40000000-0000-4000-8000-000000000004"
		convExtSrc = "40000000-0000-4000-8000-000000000040"
		trajExt    = "40000000-0000-4000-8000-000000000044"
	)

	makeSys := func(cid string) string {
		return `<identity>Agent</identity>\n<user_information>\nConversation ID: ` + cid + `\nArtifact Directory Path: /app/brain/` + cid + `\n</user_information>`
	}
	makePayload := func(cid, traj, forkSource, lastExec, modelSig string) []byte {
		sid := HashAntigravitySessionID([]byte(cid))
		labels := `"cascade_id":"` + cid + `","root_cascade_id":"` + cid + `","trajectory_id":"` + traj + `","request_id":"` + traj + `-1"`
		if forkSource != "" {
			labels += `,"fork_source_cascade_id":"` + forkSource + `","fork_boundary_step_index":"3"`
		}
		if lastExec != "" {
			labels += `,"last_execution_id":"` + lastExec + `"`
		}
		contents := `[{"role":"user","parts":[{"text":"hello"}]}]`
		if modelSig != "" {
			contents = `[{"role":"user","parts":[{"text":"hello"}]},{"role":"model","parts":[{"text":"hi","thoughtSignature":"` + modelSig + `"}]},{"role":"user","parts":[{"text":"next"}]}]`
		}
		return []byte(`{"requestId":"agent/` + cid + `/1000/` + traj + `/1","model":"` + model + `","request":{"systemInstruction":{"parts":[{"text":"` + makeSys(cid) + `"}]},"contents":` + contents + `,"sessionId":"` + sid + `","labels":{` + labels + `}}}`)
	}

	// 1. Parent A Turn 1 on Account A: untouched and claims ownership of convA.
	parentIn := makePayload(convA, trajA, "", "", "")
	parentOut, mutated, err := PrepareAntigravityRelayRequest(ctx, parentIn, AntigravityRelayPrepareParams{
		API:      antigravityrelay.APICloudCode,
		Call:     "streamGenerateContent",
		AuthID:   "ag-a",
		Scope:    scopeA,
		Model:    model,
		Generate: true,
	})
	if err != nil {
		t.Fatalf("parent Turn 1 error = %v", err)
	}
	if mutated || string(parentOut) != string(parentIn) {
		t.Fatalf("parent Turn 1 should stay untouched, mutated=%v", mutated)
	}
	cache.RecordAntigravityCredentialSignatureContext(ctx, scopeA, sigA1)

	// 2. Same-account Fork B Step 1 on Account A:
	//    - IDs must NOT be marked external or remapped;
	//    - <user_information> must rewrite convB -> convA;
	//    - sigA1 stays intact.
	forkBStep1 := makePayload(convB, trajB, convA, execA1, sigA1)
	outB1, mutatedB1, err := PrepareAntigravityRelayRequest(ctx, forkBStep1, AntigravityRelayPrepareParams{
		API:      antigravityrelay.APICloudCode,
		Call:     "streamGenerateContent",
		AuthID:   "ag-a",
		Scope:    scopeA,
		Model:    model,
		Generate: true,
	})
	if err != nil {
		t.Fatalf("fork B Step 1 error = %v", err)
	}
	if !mutatedB1 {
		t.Fatal("fork B Step 1 expected mutated=true for systemInstruction rewrite")
	}
	if got := ojson.GetBytesNoCopy(outB1, "request.labels.cascade_id").String(); got != convB {
		t.Fatalf("fork B Step 1 cascade_id = %q, want untouched %q", got, convB)
	}
	if got := ojson.GetBytesNoCopy(outB1, "request.labels.fork_source_cascade_id").String(); got != convA {
		t.Fatalf("fork B Step 1 fork_source_cascade_id = %q, want %q", got, convA)
	}
	if got := ojson.GetBytesNoCopy(outB1, "request.labels.trajectory_id").String(); got != trajB {
		t.Fatalf("fork B Step 1 trajectory_id = %q, want %q", got, trajB)
	}
	if got := ojson.GetBytesNoCopy(outB1, "request.sessionId").String(); got != HashAntigravitySessionID([]byte(convB)) {
		t.Fatalf("fork B Step 1 sessionId was remapped: %q", got)
	}
	sysB1 := ojson.GetBytesNoCopy(outB1, "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(sysB1, "Conversation ID: "+convA) || !strings.Contains(sysB1, "/app/brain/"+convA) {
		t.Fatalf("fork B Step 1 systemInstruction not canonicalized to convA: %s", sysB1)
	}
	if strings.Contains(sysB1, convB) {
		t.Fatalf("fork B Step 1 systemInstruction still contains convB: %s", sysB1)
	}
	cache.RecordAntigravityCredentialSignatureContext(ctx, scopeA, sigB1)

	// Simulate proxy restart (drop in-memory LRU, keep BoltStore KV).
	antigravityrelay.ResetIsolationForTest()

	// 3. Same-account Fork B Step 2 after restart (even if fork_source_cascade_id were omitted):
	//    must still rewrite convB -> convA consistently via persisted ForkSystemConvID!
	forkBStep2 := makePayload(convB, trajB, "", execB1, sigB1)
	outB2, mutatedB2, err := PrepareAntigravityRelayRequest(ctx, forkBStep2, AntigravityRelayPrepareParams{
		API:      antigravityrelay.APICloudCode,
		Call:     "streamGenerateContent",
		AuthID:   "ag-a",
		Scope:    scopeA,
		Model:    model,
		Generate: true,
	})
	if err != nil {
		t.Fatalf("fork B Step 2 error = %v", err)
	}
	if !mutatedB2 {
		t.Fatal("fork B Step 2 expected mutated=true")
	}
	sysB2 := ojson.GetBytesNoCopy(outB2, "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(sysB2, "Conversation ID: "+convA) || !strings.Contains(sysB2, "/app/brain/"+convA) {
		t.Fatalf("fork B Step 2 systemInstruction did not stay canonicalized to convA after restart: %s", sysB2)
	}

	// 4. Nested Fork C of Fork B on Account A (after another restart):
	//    fork_source_cascade_id is convB, so C must resolve transitively to root convA!
	antigravityrelay.ResetIsolationForTest()
	forkCStep1 := makePayload(convC, trajC, convB, execB1, sigB1)
	outC1, mutatedC1, err := PrepareAntigravityRelayRequest(ctx, forkCStep1, AntigravityRelayPrepareParams{
		API:      antigravityrelay.APICloudCode,
		Call:     "streamGenerateContent",
		AuthID:   "ag-a",
		Scope:    scopeA,
		Model:    model,
		Generate: true,
	})
	if err != nil {
		t.Fatalf("nested fork C Step 1 error = %v", err)
	}
	if !mutatedC1 {
		t.Fatal("nested fork C Step 1 expected mutated=true")
	}
	if got := ojson.GetBytesNoCopy(outC1, "request.labels.cascade_id").String(); got != convC {
		t.Fatalf("nested fork C cascade_id = %q, want %q", got, convC)
	}
	if got := ojson.GetBytesNoCopy(outC1, "request.labels.fork_source_cascade_id").String(); got != convB {
		t.Fatalf("nested fork C fork_source_cascade_id = %q, want %q", got, convB)
	}
	sysC1 := ojson.GetBytesNoCopy(outC1, "request.systemInstruction.parts.0.text").String()
	if !strings.Contains(sysC1, "Conversation ID: "+convA) || !strings.Contains(sysC1, "/app/brain/"+convA) {
		t.Fatalf("nested fork C systemInstruction did not resolve transitively to root convA: %s", sysC1)
	}

	// 5. Cross-account failover of Fork B onto Account B:
	//    must remap fork_source_cascade_id AND cascade_id, scrub sigA1,
	//    and NEVER rewrite <user_information> to Account A's convA.
	outBX, mutatedBX, err := PrepareAntigravityRelayRequest(ctx, forkBStep1, AntigravityRelayPrepareParams{
		API:          antigravityrelay.APICloudCode,
		Call:         "streamGenerateContent",
		AuthID:       "ag-b",
		Scope:        scopeB,
		Model:        model,
		CrossAccount: true,
		Generate:     true,
	})
	if err != nil {
		t.Fatalf("cross-account fork B error = %v", err)
	}
	if !mutatedBX {
		t.Fatal("cross-account fork B expected mutated=true")
	}
	if got := ojson.GetBytesNoCopy(outBX, "request.labels.cascade_id").String(); got == convB {
		t.Fatalf("cross-account fork B leaked cascade_id %q", got)
	}
	if got := ojson.GetBytesNoCopy(outBX, "request.labels.fork_source_cascade_id").String(); got == convA {
		t.Fatalf("cross-account fork B leaked Account A's fork_source_cascade_id %q", got)
	}
	if strings.Contains(string(outBX), sigA1) {
		t.Fatalf("cross-account fork B leaked Account A's thoughtSignature")
	}
	sysBX := ojson.GetBytesNoCopy(outBX, "request.systemInstruction.parts.0.text").String()
	if strings.Contains(sysBX, convA) {
		t.Fatalf("cross-account fork B leaked Account A's convA into systemInstruction: %s", sysBX)
	}

	// 6. External pre-proxy fork (fork_source_cascade_id never seen by proxy):
	//    must still be marked external, remap fork_source_cascade_id & cascade_id,
	//    and leave <user_information> untouched.
	extFork := makePayload(convExt, trajExt, convExtSrc, "", "")
	extFork = []byte(strings.Replace(string(extFork), `[{"role":"user","parts":[{"text":"hello"}]}]`, `[{"role":"user","parts":[{"text":"hello"}]},{"role":"model","parts":[{"text":"prev"}]},{"role":"user","parts":[{"text":"next"}]}]`, 1))
	outExt, mutatedExt, err := PrepareAntigravityRelayRequest(ctx, extFork, AntigravityRelayPrepareParams{
		API:      antigravityrelay.APICloudCode,
		Call:     "streamGenerateContent",
		AuthID:   "ag-a",
		Scope:    scopeA,
		Model:    model,
		Generate: true,
	})
	if err != nil {
		t.Fatalf("external fork error = %v", err)
	}
	if !mutatedExt {
		t.Fatal("external fork expected mutated=true")
	}
	if got := ojson.GetBytesNoCopy(outExt, "request.labels.cascade_id").String(); got == convExt {
		t.Fatalf("external fork cascade_id was not remapped: %q", got)
	}
	if got := ojson.GetBytesNoCopy(outExt, "request.labels.fork_source_cascade_id").String(); got == convExtSrc {
		t.Fatalf("external fork fork_source_cascade_id was not remapped: %q", got)
	}
	sysExt := ojson.GetBytesNoCopy(outExt, "request.systemInstruction.parts.0.text").String()
	if strings.Contains(sysExt, convExtSrc) {
		t.Fatalf("external fork wrongly rewrote systemInstruction to unowned source: %s", sysExt)
	}
}
