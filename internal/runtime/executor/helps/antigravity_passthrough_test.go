package helps

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/cache"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/signature/signaturetest"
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

func TestPrepareAntigravityRelayRequestForkIsolation(t *testing.T) {
	ctx := context.Background()
	cache.ClearAntigravityCredentialSignatures()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		cache.ClearAntigravityCredentialSignatures()
		antigravityrelay.ResetIsolationForTest()
	})

	dbPath := filepath.Join(t.TempDir(), "fork-iso.db")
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
	//    must pass byte-for-byte unchanged (IDs not misclassified as external,
	//    systemInstruction untouched, sigA1 preserved).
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
	if mutatedB1 || string(outB1) != string(forkBStep1) {
		t.Fatalf("same-account fork B Step 1 must pass byte-for-byte unchanged, mutated=%v out=%s", mutatedB1, string(outB1))
	}
	cache.RecordAntigravityCredentialSignatureContext(ctx, scopeA, sigB1)

	// 3. Nested Fork C of Fork B on Account A (after proxy restart):
	//    must also pass byte-for-byte unchanged.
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
	if mutatedC1 || string(outC1) != string(forkCStep1) {
		t.Fatalf("same-account nested fork C must pass byte-for-byte unchanged, mutated=%v out=%s", mutatedC1, string(outC1))
	}

	// 4. Cross-account failover of Fork B onto Account B:
	//    must remap fork_source_cascade_id and cascade_id, scrub sigA1,
	//    and leave systemInstruction untouched.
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
	if got := ojson.GetBytesNoCopy(outBX, "request.systemInstruction.parts.0.text").String(); strings.Contains(got, convA) {
		t.Fatalf("cross-account fork B leaked Account A's convA into systemInstruction: %s", got)
	}

	// 5. External pre-proxy fork (fork_source_cascade_id never seen by proxy):
	//    must still be marked external and remap fork_source_cascade_id & cascade_id.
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
}

func TestPrepareAntigravityRelayRequestClaudeSplitThinkingIsolation(t *testing.T) {
	ctx := context.Background()
	cache.ClearAntigravityCredentialSignatures()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		cache.ClearAntigravityCredentialSignatures()
		antigravityrelay.ResetIsolationForTest()
	})

	const (
		scopeA = "antigravity:account-a"
		scopeB = "antigravity:account-b"
		model  = "claude-sonnet-5-5-high"

		convForeign = "98a0ab78-68f4-42d6-9be3-622ed1f1cd28"
		trajForeign = "98a0ab78-68f4-42d6-9be3-622ed1f10001"
		convOwned   = "77000000-0000-4000-8000-000000000001"
		trajOwned   = "77000000-0000-4000-8000-000000000011"
	)

	sigA := signaturetest.AntigravityCAQSWithChannel(61)
	sigB := signaturetest.AntigravityCAQSWithChannel(62)
	cache.RecordAntigravityCredentialSignatureContext(ctx, scopeA, sigA)
	cache.RecordAntigravityCredentialSignatureContext(ctx, scopeB, sigB)

	// 1. Exact reproduction of resuming a legacy agy Claude conversation on a
	//    different account when startup already bound scopeB (CrossAccount=false).
	//    agy attaches thoughtSignature onto parts[1] (functionCall) while parts[0]
	//    carries thought:true without a direct signature key. Both the foreign
	//    signature and the orphaned thought:true part must be removed.
	sidForeign := HashAntigravitySessionID([]byte(convForeign))
	resumeBody := []byte(`{"requestId":"agent/` + convForeign + `/1000/` + trajForeign + `/1","model":"` + model + `","request":{"contents":[` +
		`{"role":"user","parts":[{"text":"prompt"}]},` +
		`{"role":"model","parts":[{"functionCall":{"id":"c0","name":"read","args":{}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"id":"c0","name":"read","response":{"ok":true}}}]},` +
		`{"role":"model","parts":[{"thought":true,"text":"secret reasoning from account A"},{"functionCall":{"id":"c1","name":"run_command","args":{"cmd":"ls"}},"thoughtSignature":"` + sigA + `"}]},` +
		`{"role":"user","parts":[{"functionResponse":{"id":"c1","name":"run_command","response":{"ok":true}}}]}` +
		`],"sessionId":"` + sidForeign + `","labels":{"cascade_id":"` + convForeign + `","root_cascade_id":"` + convForeign + `","trajectory_id":"` + trajForeign + `","request_id":"` + trajForeign + `-1"}}}`)

	outResume, mutatedResume, errResume := PrepareAntigravityRelayRequest(ctx, resumeBody, AntigravityRelayPrepareParams{
		API:          antigravityrelay.APICloudCode,
		Call:         "streamGenerateContent",
		AuthID:       "ag-b",
		Scope:        scopeB,
		Model:        model,
		CrossAccount: false,
		Generate:     true,
	})
	if errResume != nil {
		t.Fatalf("PrepareAntigravityRelayRequest(resume) error = %v", errResume)
	}
	if !mutatedResume {
		t.Fatal("expected mutated=true when resuming foreign Claude conversation on scopeB")
	}
	outResumeStr := string(outResume)
	if strings.Contains(outResumeStr, sigA) {
		t.Fatalf("resumed Claude payload leaked foreign signature: %s", outResumeStr)
	}
	if strings.Contains(outResumeStr, `"thought":true`) || strings.Contains(outResumeStr, "secret reasoning from account A") {
		t.Fatalf("resumed Claude payload left unsigned thought block behind: %s", outResumeStr)
	}
	if got := ojson.GetBytesNoCopy(outResume, "request.labels.cascade_id").String(); got == convForeign {
		t.Fatalf("resumed foreign cascade_id was not remapped: %q", got)
	}
	turn3Parts := ojson.GetBytesNoCopy(outResume, "request.contents.3.parts").Array()
	if len(turn3Parts) != 1 || turn3Parts[0].Get("functionCall.name").String() != "run_command" {
		t.Fatalf("contents[3].parts = %s, want only surviving run_command functionCall", ojson.GetBytesNoCopy(outResume, "request.contents.3.parts").Raw)
	}

	// 2. Same-account legacy split thinking with owned signature must pass
	//    byte-for-byte unchanged.
	sidOwned := HashAntigravitySessionID([]byte(convOwned))
	antigravityrelay.ClaimIDOwner("cascade", convOwned, kvstore.HashKeyPart(scopeB))
	antigravityrelay.ClaimIDOwner("trajectory", trajOwned, kvstore.HashKeyPart(scopeB))
	antigravityrelay.ClaimIDOwner("session_id", sidOwned, kvstore.HashKeyPart(scopeB))

	ownedSplitBody := []byte(`{"requestId":"agent/` + convOwned + `/1000/` + trajOwned + `/2","model":"` + model + `","request":{"contents":[` +
		`{"role":"user","parts":[{"text":"prompt"}]},` +
		`{"role":"model","parts":[{"thought":true,"text":"account B reasoning"},{"functionCall":{"id":"c2","name":"run_command","args":{"cmd":"pwd"}},"thoughtSignature":"` + sigB + `"}]},` +
		`{"role":"user","parts":[{"functionResponse":{"id":"c2","name":"run_command","response":{"ok":true}}}]}` +
		`],"sessionId":"` + sidOwned + `","labels":{"cascade_id":"` + convOwned + `","root_cascade_id":"` + convOwned + `","trajectory_id":"` + trajOwned + `","request_id":"` + trajOwned + `-2"}}}`)

	outOwned, mutatedOwned, errOwned := PrepareAntigravityRelayRequest(ctx, ownedSplitBody, AntigravityRelayPrepareParams{
		API:          antigravityrelay.APICloudCode,
		Call:         "streamGenerateContent",
		AuthID:       "ag-b",
		Scope:        scopeB,
		Model:        model,
		CrossAccount: false,
		Generate:     true,
	})
	if errOwned != nil {
		t.Fatalf("PrepareAntigravityRelayRequest(owned split) error = %v", errOwned)
	}
	if mutatedOwned || string(outOwned) != string(ownedSplitBody) {
		t.Fatalf("same-account owned split Claude request must stay byte-for-byte unchanged, mutated=%v out=%s", mutatedOwned, string(outOwned))
	}

	// 3. Same-account Claude request containing an unsigned thought:true block
	//    with zero signatures (e.g. after switching from Gemini to Claude) must
	//    still scrub the unsigned thought block.
	unsignedBody := []byte(`{"requestId":"agent/` + convOwned + `/1000/` + trajOwned + `/3","model":"` + model + `","request":{"contents":[` +
		`{"role":"user","parts":[{"text":"prompt"}]},` +
		`{"role":"model","parts":[{"thought":true,"text":"prior gemini thought"},{"text":"prior answer"}]},` +
		`{"role":"user","parts":[{"text":"continue on claude"}]}` +
		`],"sessionId":"` + sidOwned + `","labels":{"cascade_id":"` + convOwned + `","root_cascade_id":"` + convOwned + `","trajectory_id":"` + trajOwned + `","request_id":"` + trajOwned + `-3"}}}`)

	outUnsigned, mutatedUnsigned, errUnsigned := PrepareAntigravityRelayRequest(ctx, unsignedBody, AntigravityRelayPrepareParams{
		API:          antigravityrelay.APICloudCode,
		Call:         "streamGenerateContent",
		AuthID:       "ag-b",
		Scope:        scopeB,
		Model:        model,
		CrossAccount: false,
		Generate:     true,
	})
	if errUnsigned != nil {
		t.Fatalf("PrepareAntigravityRelayRequest(unsigned thought) error = %v", errUnsigned)
	}
	if !mutatedUnsigned {
		t.Fatal("expected mutated=true when scrubbing unsigned Claude thought block")
	}
	if strings.Contains(string(outUnsigned), `"thought":true`) || strings.Contains(string(outUnsigned), "prior gemini thought") {
		t.Fatalf("unsigned Claude thought block survived relay preparation: %s", string(outUnsigned))
	}
	if got := ojson.GetBytesNoCopy(outUnsigned, "request.contents.1.parts.0.text").String(); got != "prior answer" {
		t.Fatalf("surviving model answer = %q, want prior answer; body=%s", got, string(outUnsigned))
	}
}

type countingSigKVClient struct {
	kvstore.KVClient
	getCalls atomic.Int32
	setCalls atomic.Int32
	casCalls atomic.Int32
}

func (c *countingSigKVClient) KVGet(ctx context.Context, key string) ([]byte, bool, error) {
	if strings.HasPrefix(key, "cpa:ag:sigown:v1:") {
		c.getCalls.Add(1)
	}
	return c.KVClient.KVGet(ctx, key)
}

func (c *countingSigKVClient) KVSet(ctx context.Context, key string, value []byte, opts kvstore.KVSetOptions) (bool, error) {
	if strings.HasPrefix(key, "cpa:ag:sigown:v1:") {
		c.setCalls.Add(1)
	}
	return c.KVClient.KVSet(ctx, key, value, opts)
}

func (c *countingSigKVClient) KVCompareAndSwap(ctx context.Context, key string, expected []byte, expectedExists bool, value []byte, ttl time.Duration) (bool, error) {
	if strings.HasPrefix(key, "cpa:ag:sigown:v1:") {
		c.casCalls.Add(1)
	}
	return c.KVClient.KVCompareAndSwap(ctx, key, expected, expectedExists, value, ttl)
}

func TestPrepareAntigravityRelayRequest_SingleSignaturePassOnSameAccountAndResponseDedup(t *testing.T) {
	baseStore, errOpen := kvstore.OpenBoltStore(
		filepath.Join(t.TempDir(), "sig-single-pass.db"),
		kvstore.WithSweepInterval(0),
		kvstore.WithTTLRefreshThreshold(0.5),
	)
	if errOpen != nil {
		t.Fatal(errOpen)
	}
	t.Cleanup(func() { _ = baseStore.Close() })

	counting := &countingSigKVClient{KVClient: baseStore}
	prevHome := kvstore.RegisterHomeProvider(func() (kvstore.KVClient, bool, error) {
		return counting, true, nil
	})
	t.Cleanup(func() { kvstore.RegisterHomeProvider(prevHome) })
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(antigravityrelay.ResetIsolationForTest)

	ctx := context.Background()
	const scope = "antigravity:single-pass-owner"
	sig1 := signaturetest.AntigravityCAQSWithChannel(701)
	sig2 := signaturetest.AntigravityCAQSWithChannel(702)

	// Duplicate signatures across SSE chunks in one response must only be recorded once each.
	sseResp := strings.Join([]string{
		`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig1 + `"}]}}]}}`,
		`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig1 + `"},{"thoughtSignature":"` + sig2 + `"}]}}]}}`,
		`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig2 + `"}]}}]}}`,
	}, "\n\n")
	RecordRelayResponseThoughtSignatures(ctx, scope, []byte(sseResp), true)
	if got := counting.setCalls.Load(); got != 2 {
		t.Fatalf("RecordRelayResponseThoughtSignatures duplicate SSE KVSet calls = %d, want 2", got)
	}

	const convID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	const trajID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	sid := HashAntigravitySessionID([]byte(convID))
	antigravityrelay.ClaimIDOwner("cascade", convID, kvstore.HashKeyPart(scope))
	antigravityrelay.ClaimIDOwner("trajectory", trajID, kvstore.HashKeyPart(scope))
	antigravityrelay.ClaimIDOwner("session_id", sid, kvstore.HashKeyPart(scope))

	body := []byte(`{"requestId":"agent/` + convID + `/1000/` + trajID + `/2","model":"gemini-4-neon-xhigh","request":{"contents":[` +
		`{"role":"user","parts":[{"text":"hi"}]},` +
		`{"role":"model","parts":[{"thought":true,"text":"t1","thoughtSignature":"` + sig1 + `"},{"text":"a1"}]},` +
		`{"role":"user","parts":[{"text":"next"}]},` +
		`{"role":"model","parts":[{"thought":true,"text":"t2","thoughtSignature":"` + sig2 + `"},{"text":"a2"}]},` +
		`{"role":"user","parts":[{"text":"go"}]}` +
		`],"sessionId":"` + sid + `","labels":{"cascade_id":"` + convID + `","root_cascade_id":"` + convID + `","trajectory_id":"` + trajID + `","request_id":"` + trajID + `-2"}}}`)

	counting.getCalls.Store(0)
	counting.casCalls.Store(0)
	out, mutated, errPrep := PrepareAntigravityRelayRequest(ctx, body, AntigravityRelayPrepareParams{
		API:          antigravityrelay.APICloudCode,
		Call:         "streamGenerateContent",
		AuthID:       "ag-single",
		Scope:        scope,
		Model:        "gemini-4-neon-xhigh",
		CrossAccount: false,
		Generate:     true,
	})
	if errPrep != nil {
		t.Fatalf("PrepareAntigravityRelayRequest error = %v", errPrep)
	}
	if mutated || string(out) != string(body) {
		t.Fatalf("expected unmutated same-account payload, mutated=%v", mutated)
	}
	// Each unique signature must be verified exactly once (not twice).
	if got := counting.getCalls.Load(); got != 2 {
		t.Fatalf("signature KVGet calls on unmutated same-account turn = %d, want 2 (1 per unique sig)", got)
	}
	if got := counting.casCalls.Load(); got != 2 {
		t.Fatalf("signature KVCompareAndSwap calls = %d, want 2 (1 per unique sig)", got)
	}
}
