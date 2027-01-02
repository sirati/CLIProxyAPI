package helps

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"path/filepath"
	"strings"
	"sync"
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

func TestObserveRelaySSEStream_UncompressedUsageSignaturesAndError(t *testing.T) {
	baseStore, errOpen := kvstore.OpenBoltStore(
		filepath.Join(t.TempDir(), "sse-stream-obs.db"),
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

	const scope = "antigravity:sse-stream-uncompressed"
	sig1 := signaturetest.AntigravityCAQSWithChannel(801)
	sig2 := signaturetest.AntigravityCAQSWithChannel(802)

	streamPayload := strings.Join([]string{
		`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig1 + `"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"totalTokenCount":15}}}`,
		"",
		`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig1 + `"},{"thoughtSignature":"` + sig2 + `"}]}}],"usageMetadata":{"promptTokenCount":10,"cachedContentTokenCount":4,"candidatesTokenCount":25,"totalTokenCount":35}}}`,
		"",
		`data: {`,
		`data:   "error": {`,
		`data:     "code": 400,`,
		`data:     "status": "INVALID_ARGUMENT",`,
		`data:     "message": "multiline stream error"`,
		`data:   }`,
		`data: }`,
		"",
	}, "\n")

	var gotObs RelaySSEObservation
	var called bool
	var sigsRecordedBeforeReturn bool
	wrapped := ObserveRelaySSEStream(io.NopCloser(strings.NewReader(streamPayload)), RelaySSEObserverOptions{
		SignatureCtx:   context.Background(),
		SignatureScope: scope,
	}, func(obs RelaySSEObservation) {
		called = true
		gotObs = obs
		sigsRecordedBeforeReturn = counting.setCalls.Load() == 2
	})

	// Read in tiny odd-sized pieces to exercise partial line buffering across chunk boundaries.
	var forwarded bytes.Buffer
	buf := make([]byte, 17)
	for {
		n, errRead := wrapped.Read(buf)
		if n > 0 {
			forwarded.Write(buf[:n])
		}
		if errRead == io.EOF {
			break
		}
		if errRead != nil {
			t.Fatalf("wrapped.Read error = %v", errRead)
		}
	}
	if !called {
		t.Fatal("done callback did not run synchronously before Read returned io.EOF")
	}
	if !sigsRecordedBeforeReturn {
		t.Fatalf("expected 2 deduplicated signature writes before EOF callback, got %d", counting.setCalls.Load())
	}
	if forwarded.String() != streamPayload {
		t.Fatalf("forwarded bytes mismatch: len=%d want=%d", forwarded.Len(), len(streamPayload))
	}
	if !gotObs.DecodeOK || !gotObs.Complete {
		t.Fatalf("expected DecodeOK && Complete, got %+v", gotObs)
	}
	if !gotObs.HasUsage || gotObs.Usage.InputTokens != 10 || gotObs.Usage.CachedTokens != 4 || gotObs.Usage.OutputTokens != 25 || gotObs.Usage.TotalTokens != 35 {
		t.Fatalf("unexpected final usage: has=%v usage=%+v", gotObs.HasUsage, gotObs.Usage)
	}
	if gotObs.ErrorFrame == nil || !strings.Contains(string(gotObs.ErrorFrame), `"multiline stream error"`) {
		t.Fatalf("unexpected ErrorFrame: %q", string(gotObs.ErrorFrame))
	}
	if !cache.HasAntigravityCredentialSignatureContext(context.Background(), scope, sig1) ||
		!cache.HasAntigravityCredentialSignatureContext(context.Background(), scope, sig2) {
		t.Fatal("expected both thought signatures to be recorded in ownership cache")
	}
}

func TestObserveRelaySSEStream_CompressedAndTruncatedGzip(t *testing.T) {
	const sample = "data: {\"response\":{\"usageMetadata\":{\"promptTokenCount\":100,\"candidatesTokenCount\":42,\"totalTokenCount\":142}}}\n\n" +
		"data: {\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"bad stream\"}}\n\n"

	encode := func(t *testing.T, enc string, truncate bool) []byte {
		t.Helper()
		var buf bytes.Buffer
		switch enc {
		case "gzip":
			w := gzip.NewWriter(&buf)
			_, _ = w.Write([]byte(sample))
			if truncate {
				if err := w.Flush(); err != nil {
					t.Fatalf("gzip Flush: %v", err)
				}
			} else {
				_ = w.Close()
			}
		case "deflate":
			w := zlib.NewWriter(&buf)
			_, _ = w.Write([]byte(sample))
			_ = w.Close()
		case "br":
			w := brotli.NewWriter(&buf)
			_, _ = w.Write([]byte(sample))
			_ = w.Close()
		case "zstd":
			w, err := zstd.NewWriter(&buf)
			if err != nil {
				t.Fatalf("zstd.NewWriter: %v", err)
			}
			_, _ = w.Write([]byte(sample))
			_ = w.Close()
		default:
			t.Fatalf("unknown encoding %q", enc)
		}
		return buf.Bytes()
	}

	for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(enc, func(t *testing.T) {
			raw := encode(t, enc, false)
			var gotObs RelaySSEObservation
			var called bool
			wrapped := ObserveRelaySSEStream(io.NopCloser(bytes.NewReader(raw)), RelaySSEObserverOptions{
				ContentEncoding: enc,
			}, func(obs RelaySSEObservation) {
				called = true
				gotObs = obs
			})
			out, errRead := io.ReadAll(wrapped)
			if errRead != nil {
				t.Fatalf("ReadAll(%s): %v", enc, errRead)
			}
			if !bytes.Equal(out, raw) {
				t.Fatalf("raw stream bytes altered for %s", enc)
			}
			if !called || !gotObs.DecodeOK || !gotObs.Complete {
				t.Fatalf("%s: called=%v obs=%+v", enc, called, gotObs)
			}
			if !gotObs.HasUsage || gotObs.Usage.OutputTokens != 42 {
				t.Fatalf("%s: unexpected usage %+v (has=%v)", enc, gotObs.Usage, gotObs.HasUsage)
			}
			if gotObs.ErrorFrame == nil || !strings.Contains(string(gotObs.ErrorFrame), "INVALID_ARGUMENT") {
				t.Fatalf("%s: unexpected ErrorFrame %q", enc, string(gotObs.ErrorFrame))
			}
		})
	}

	t.Run("truncated flushed gzip closed before EOF", func(t *testing.T) {
		raw := encode(t, "gzip", true)
		// Deliver raw bytes once, then block/abort by closing before EOF.
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write(raw)
		}()
		var gotObs RelaySSEObservation
		var called bool
		wrapped := ObserveRelaySSEStream(pr, RelaySSEObserverOptions{
			ContentEncoding: "gzip",
		}, func(obs RelaySSEObservation) {
			called = true
			gotObs = obs
		})
		buf := make([]byte, len(raw))
		if _, errRead := io.ReadFull(wrapped, buf); errRead != nil {
			t.Fatalf("ReadFull truncated gzip: %v", errRead)
		}
		if errClose := wrapped.Close(); errClose != nil {
			t.Fatalf("Close truncated gzip: %v", errClose)
		}
		_ = pw.Close()
		if !called {
			t.Fatal("done callback did not run synchronously on Close")
		}
		if !gotObs.DecodeOK || gotObs.Complete {
			t.Fatalf("expected DecodeOK=true Complete=false, got %+v", gotObs)
		}
		if !gotObs.HasUsage || gotObs.Usage.OutputTokens != 42 {
			t.Fatalf("expected usage from flushed gzip frame, got has=%v usage=%+v", gotObs.HasUsage, gotObs.Usage)
		}
		if gotObs.ErrorFrame == nil || !strings.Contains(string(gotObs.ErrorFrame), "INVALID_ARGUMENT") {
			t.Fatalf("expected error frame from flushed gzip frame, got %q", string(gotObs.ErrorFrame))
		}
	})
}

func TestObserveRelaySSEStream_InvalidCompressedStreamDoesNotFailClientRead(t *testing.T) {
	garbage := bytes.Repeat([]byte("not-actually-gzip-data-"), 2000)
	var gotObs RelaySSEObservation
	var called bool
	wrapped := ObserveRelaySSEStream(io.NopCloser(bytes.NewReader(garbage)), RelaySSEObserverOptions{
		ContentEncoding: "gzip",
	}, func(obs RelaySSEObservation) {
		called = true
		gotObs = obs
	})
	out, errRead := io.ReadAll(wrapped)
	if errRead != nil {
		t.Fatalf("ReadAll must not fail on invalid gzip payload: %v", errRead)
	}
	if !bytes.Equal(out, garbage) {
		t.Fatal("client did not receive verbatim raw bytes on invalid compressed stream")
	}
	if !called || gotObs.DecodeOK || !gotObs.Complete || gotObs.RawBytes != int64(len(garbage)) {
		t.Fatalf("unexpected obs on invalid gzip: called=%v obs=%+v", called, gotObs)
	}
}

type chunkedRepeatReader struct {
	chunks    [][]byte
	idx       int
	offset    int
	repeatCnt int
	repeatIdx int
	repeatBuf []byte
	tail      []byte
	tailOff   int
}

func (r *chunkedRepeatReader) Read(p []byte) (int, error) {
	if r.repeatIdx < r.repeatCnt {
		rem := r.repeatBuf[r.offset:]
		n := copy(p, rem)
		r.offset += n
		if r.offset >= len(r.repeatBuf) {
			r.offset = 0
			r.repeatIdx++
		}
		return n, nil
	}
	if r.tailOff < len(r.tail) {
		n := copy(p, r.tail[r.tailOff:])
		r.tailOff += n
		return n, nil
	}
	return 0, io.EOF
}

func (r *chunkedRepeatReader) Close() error { return nil }

func TestObserveRelaySSEStream_LargeStreamBoundedMemory(t *testing.T) {
	cache.ClearAntigravityCredentialSignatures()
	t.Cleanup(cache.ClearAntigravityCredentialSignatures)

	const scope = "antigravity:sse-large-stream"
	sig := signaturetest.AntigravityCAQSWithChannel(803)
	// Each repeated SSE event is ~4 KiB; 6144 repetitions = ~24 MiB (> old 16 MiB relayCopyLimit).
	fillerChunk := []byte(`data: {"response":{"candidates":[{"content":{"parts":[{"text":"` + strings.Repeat("x", 4000) + `"}]}}]}}` + "\n\n")
	tailChunk := []byte(`data: {"response":{"candidates":[{"content":{"parts":[{"thoughtSignature":"` + sig + `"}]}}],"usageMetadata":{"promptTokenCount":500,"candidatesTokenCount":999,"totalTokenCount":1499}}}` + "\n\n")

	reader := &chunkedRepeatReader{
		repeatBuf: fillerChunk,
		repeatCnt: 6144,
		tail:      tailChunk,
	}

	var gotObs RelaySSEObservation
	wrapped := ObserveRelaySSEStream(reader, RelaySSEObserverOptions{
		SignatureCtx:   context.Background(),
		SignatureScope: scope,
	}, func(obs RelaySSEObservation) {
		gotObs = obs
	})

	buf := make([]byte, 32<<10)
	var totalRead int64
	for {
		n, errRead := wrapped.Read(buf)
		totalRead += int64(n)
		if errRead == io.EOF {
			break
		}
		if errRead != nil {
			t.Fatalf("Read large stream: %v", errRead)
		}
	}

	if totalRead <= relayCopyLimit {
		t.Fatalf("test stream len = %d, want > %d", totalRead, relayCopyLimit)
	}
	if !gotObs.DecodeOK || !gotObs.Complete || !gotObs.HasUsage || gotObs.Usage.OutputTokens != 999 {
		t.Fatalf("large stream observation failed: %+v", gotObs)
	}
	if !cache.HasAntigravityCredentialSignatureContext(context.Background(), scope, sig) {
		t.Fatal("expected thought signature at >24 MiB offset to be recorded")
	}
	obsBody, ok := wrapped.(*relayObservedSSEBody)
	if !ok {
		t.Fatalf("unexpected wrapper type %T", wrapped)
	}
	if cap(obsBody.parser.lineBuf) > relayStreamRetainLineCap {
		t.Fatalf("lineBuf retained oversized cap=%d (> %d)", cap(obsBody.parser.lineBuf), relayStreamRetainLineCap)
	}
}

func TestObserveRelaySSEStream_OversizedSingleLineSkippedCleanly(t *testing.T) {
	// Construct a >4 MiB single SSE data line followed by a normal usageMetadata line.
	oversizedPrefix := []byte(`data: {"response":{"candidates":[{"content":{"parts":[{"text":"`)
	oversizedChunk := bytes.Repeat([]byte("A"), 64<<10)
	oversizedSuffix := []byte(`"}]}}]}}` + "\n\n")
	validLine := []byte(`data: {"response":{"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":34,"totalTokenCount":46}}}` + "\n\n")

	var stream bytes.Buffer
	stream.Write(oversizedPrefix)
	for range 70 { // 70 * 64 KiB = 4.48 MiB > relayStreamMaxEventBytes (4 MiB)
		stream.Write(oversizedChunk)
	}
	stream.Write(oversizedSuffix)
	stream.Write(validLine)

	var gotObs RelaySSEObservation
	wrapped := ObserveRelaySSEStream(io.NopCloser(bytes.NewReader(stream.Bytes())), RelaySSEObserverOptions{}, func(obs RelaySSEObservation) {
		gotObs = obs
	})

	// Read in 32 KiB chunks to exercise multi-chunk oversized skipping.
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, errRead := wrapped.Read(buf)
		total += int64(n)
		if errRead == io.EOF {
			break
		}
		if errRead != nil {
			t.Fatalf("Read oversized line stream: %v", errRead)
		}
	}
	if total != int64(stream.Len()) {
		t.Fatalf("read total = %d, want %d", total, stream.Len())
	}
	if !gotObs.DecodeOK || !gotObs.Complete || !gotObs.HasUsage || gotObs.Usage.OutputTokens != 34 {
		t.Fatalf("expected valid line after >4 MiB line to be observed, got %+v", gotObs)
	}
}

func TestObserveRelaySSEStream_MultilineOversizedMiddleLineResetsAssembler(t *testing.T) {
	oversizedMid := bytes.Repeat([]byte("M"), relayStreamMaxEventBytes+1024)
	validUsageLine := []byte(`data: {"response":{"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":25,"totalTokenCount":40}}}` + "\n\n")
	validErrorLine := []byte(`data: {"error":{"code":400,"status":"INVALID_ARGUMENT","message":"after oversized multiline"}}` + "\n\n")

	buildMultilineDataStream := func(withTrailingBlank bool) []byte {
		var buf bytes.Buffer
		buf.WriteString("data: {\n")
		buf.WriteString(`data:   "partial": "prefix",` + "\n")
		buf.WriteString(`data:   "huge": "`)
		buf.Write(oversizedMid)
		buf.WriteString("\"\n")
		buf.WriteString("data: }\n")
		if withTrailingBlank {
			buf.WriteByte('\n')
		}
		buf.Write(validUsageLine)
		buf.Write(validErrorLine)
		return buf.Bytes()
	}

	buildMultilineRawStream := func() []byte {
		var buf bytes.Buffer
		buf.WriteString("{\n")
		buf.WriteString(`  "partial": "prefix",` + "\n")
		buf.WriteString(`  "huge": "`)
		buf.Write(oversizedMid)
		buf.WriteString("\"\n")
		buf.WriteString("}\n\n")
		buf.WriteString(`{"response":{"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":25,"totalTokenCount":40}}}` + "\n\n")
		buf.WriteString(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"after oversized multiline"}}` + "\n\n")
		return buf.Bytes()
	}

	cases := []struct {
		name      string
		payload   []byte
		chunkSize int
	}{
		{name: "data multiline buffered path without trailing blank", payload: buildMultilineDataStream(false), chunkSize: 32 << 10},
		{name: "data multiline buffered path with trailing blank", payload: buildMultilineDataStream(true), chunkSize: 32 << 10},
		{name: "data multiline fast path without trailing blank", payload: buildMultilineDataStream(false), chunkSize: len(oversizedMid) + (64 << 10)},
		{name: "raw multiline buffered path", payload: buildMultilineRawStream(), chunkSize: 32 << 10},
		{name: "raw multiline fast path", payload: buildMultilineRawStream(), chunkSize: len(oversizedMid) + (64 << 10)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotObs RelaySSEObservation
			var called bool
			wrapped := ObserveRelaySSEStream(io.NopCloser(bytes.NewReader(tc.payload)), RelaySSEObserverOptions{}, func(obs RelaySSEObservation) {
				called = true
				gotObs = obs
			})

			buf := make([]byte, tc.chunkSize)
			var total int64
			for {
				n, errRead := wrapped.Read(buf)
				total += int64(n)
				if errRead == io.EOF {
					break
				}
				if errRead != nil {
					t.Fatalf("Read error = %v", errRead)
				}
			}
			if total != int64(len(tc.payload)) {
				t.Fatalf("read total = %d, want %d", total, len(tc.payload))
			}
			if !called || !gotObs.DecodeOK || !gotObs.Complete {
				t.Fatalf("unexpected observation state: called=%v obs=%+v", called, gotObs)
			}
			if !gotObs.HasUsage || gotObs.Usage.InputTokens != 15 || gotObs.Usage.OutputTokens != 25 || gotObs.Usage.TotalTokens != 40 {
				t.Fatalf("usage after oversized multiline = (has=%v, %+v), want 15/25/40", gotObs.HasUsage, gotObs.Usage)
			}
			if gotObs.ErrorFrame == nil || !strings.Contains(string(gotObs.ErrorFrame), "after oversized multiline") {
				t.Fatalf("ErrorFrame after oversized multiline = %q, want INVALID_ARGUMENT frame", string(gotObs.ErrorFrame))
			}
		})
	}
}

type gatedStepReadCloser struct {
	mu      sync.Mutex
	steps   []gatedReadStep
	stepIdx int
	closed  bool
}

type gatedReadStep struct {
	entered chan struct{}
	release chan struct{}
	data    []byte
	err     error
}

func (r *gatedStepReadCloser) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.stepIdx >= len(r.steps) {
		r.mu.Unlock()
		return 0, io.EOF
	}
	step := r.steps[r.stepIdx]
	r.stepIdx++
	r.mu.Unlock()

	if step.entered != nil {
		close(step.entered)
	}
	if step.release != nil {
		<-step.release
	}
	n := copy(p, step.data)
	return n, step.err
}

func (r *gatedStepReadCloser) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	return nil
}

func TestObserveRelaySSEStream_ConcurrentReadAndClose(t *testing.T) {
	sampleEvents := strings.Repeat("data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello world\"}]}}],\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":5,\"totalTokenCount\":15}}}\n\n", 16)
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(sampleEvents))
	_ = gzw.Close()
	gzippedSample := gzBuf.Bytes()

	t.Run("uncompressed concurrent Read and Close", func(t *testing.T) {
		for iter := range 40 {
			pr, pw := io.Pipe()
			var doneCalls atomic.Int32
			wrapped := ObserveRelaySSEStream(pr, RelaySSEObserverOptions{}, func(RelaySSEObservation) {
				doneCalls.Add(1)
			})

			readStarted := make(chan struct{})
			var readOnce sync.Once
			var wg sync.WaitGroup
			wg.Add(3)

			// Producer feeds small chunks until EOF or pipe close.
			go func() {
				defer wg.Done()
				defer func() { _ = pw.Close() }()
				raw := []byte(sampleEvents)
				for off := 0; off < len(raw); off += 37 {
					end := min(off+37, len(raw))
					if _, errW := pw.Write(raw[off:end]); errW != nil {
						return
					}
				}
			}()

			// Reader reads continuously until EOF or error.
			go func() {
				defer wg.Done()
				buf := make([]byte, 29)
				for {
					n, errRead := wrapped.Read(buf)
					if n > 0 {
						readOnce.Do(func() { close(readStarted) })
					}
					if errRead != nil {
						readOnce.Do(func() { close(readStarted) })
						return
					}
				}
			}()

			// Closer closes concurrently right after reading begins.
			go func() {
				defer wg.Done()
				<-readStarted
				_ = wrapped.Close()
			}()

			doneAll := make(chan struct{})
			go func() {
				wg.Wait()
				close(doneAll)
			}()
			select {
			case <-doneAll:
			case <-time.After(5 * time.Second):
				t.Fatalf("iter %d: deadlock during concurrent uncompressed Read and Close", iter)
			}
			if got := doneCalls.Load(); got != 1 {
				t.Fatalf("iter %d: doneCalls = %d, want 1", iter, got)
			}
		}
	})

	t.Run("compressed gzip concurrent Read and Close", func(t *testing.T) {
		for iter := range 40 {
			pr, pw := io.Pipe()
			var doneCalls atomic.Int32
			wrapped := ObserveRelaySSEStream(pr, RelaySSEObserverOptions{
				ContentEncoding: "gzip",
			}, func(RelaySSEObservation) {
				doneCalls.Add(1)
			})
			obsBody, ok := wrapped.(*relayObservedSSEBody)
			if !ok {
				t.Fatalf("unexpected wrapper type %T", wrapped)
			}

			readStarted := make(chan struct{})
			var readOnce sync.Once
			var wg sync.WaitGroup
			wg.Add(3)

			go func() {
				defer wg.Done()
				defer func() { _ = pw.Close() }()
				for off := 0; off < len(gzippedSample); off += 23 {
					end := min(off+23, len(gzippedSample))
					if _, errW := pw.Write(gzippedSample[off:end]); errW != nil {
						return
					}
				}
			}()

			go func() {
				defer wg.Done()
				buf := make([]byte, 19)
				for {
					n, errRead := wrapped.Read(buf)
					if n > 0 {
						readOnce.Do(func() { close(readStarted) })
					}
					if errRead != nil {
						readOnce.Do(func() { close(readStarted) })
						return
					}
				}
			}()

			go func() {
				defer wg.Done()
				<-readStarted
				_ = wrapped.Close()
			}()

			doneAll := make(chan struct{})
			go func() {
				wg.Wait()
				close(doneAll)
			}()
			select {
			case <-doneAll:
			case <-time.After(5 * time.Second):
				t.Fatalf("iter %d: deadlock during concurrent compressed Read and Close", iter)
			}
			if got := doneCalls.Load(); got != 1 {
				t.Fatalf("iter %d: doneCalls = %d, want 1", iter, got)
			}
			obsBody.mu.Lock()
			doneCh := obsBody.doneCh
			obsBody.mu.Unlock()
			if doneCh != nil {
				select {
				case <-doneCh:
				default:
					t.Fatalf("iter %d: decoder goroutine still running after Close", iter)
				}
			}
		}
	})

	t.Run("compressed post-Close Read does not spawn decoder goroutine", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		src := &gatedStepReadCloser{
			steps: []gatedReadStep{
				{entered: entered, release: release, data: gzippedSample, err: nil},
			},
		}
		var doneCalls atomic.Int32
		wrapped := ObserveRelaySSEStream(src, RelaySSEObserverOptions{
			ContentEncoding: "gzip",
		}, func(RelaySSEObservation) {
			doneCalls.Add(1)
		})
		obsBody := wrapped.(*relayObservedSSEBody)

		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, len(gzippedSample))
			_, _ = wrapped.Read(buf)
		}()

		// Wait until Read is blocked inside underlying body.Read, then Close first.
		<-entered
		if errClose := wrapped.Close(); errClose != nil {
			t.Fatalf("Close error = %v", errClose)
		}
		if got := doneCalls.Load(); got != 1 {
			t.Fatalf("doneCalls after Close = %d, want 1", got)
		}

		// Now let body.Read return bytes AFTER Close has completed.
		close(release)
		select {
		case <-readDone:
		case <-time.After(3 * time.Second):
			t.Fatal("Read did not return after release")
		}

		obsBody.mu.Lock()
		closed := obsBody.closed
		pw := obsBody.pw
		doneCh := obsBody.doneCh
		rawBytes := obsBody.rawBytes
		obsBody.mu.Unlock()
		if !closed || pw != nil || doneCh != nil || rawBytes != 0 {
			t.Fatalf("post-Close Read leaked decoder state: closed=%v pw=%v doneCh=%v rawBytes=%d", closed, pw != nil, doneCh != nil, rawBytes)
		}
		if got := doneCalls.Load(); got != 1 {
			t.Fatalf("doneCalls after post-Close Read = %d, want 1", got)
		}
	})

	t.Run("compressed Close after first chunk shuts down decoder cleanly before second Read returns", func(t *testing.T) {
		split := len(gzippedSample) / 2
		entered2 := make(chan struct{})
		release2 := make(chan struct{})
		src := &gatedStepReadCloser{
			steps: []gatedReadStep{
				{data: gzippedSample[:split], err: nil},
				{entered: entered2, release: release2, data: gzippedSample[split:], err: io.EOF},
			},
		}
		var doneCalls atomic.Int32
		wrapped := ObserveRelaySSEStream(src, RelaySSEObserverOptions{
			ContentEncoding: "gzip",
		}, func(RelaySSEObservation) {
			doneCalls.Add(1)
		})
		obsBody := wrapped.(*relayObservedSSEBody)

		// First Read starts the decoder goroutine.
		buf1 := make([]byte, split)
		if n, errRead := wrapped.Read(buf1); errRead != nil || n != split {
			t.Fatalf("first Read = (%d, %v), want (%d, nil)", n, errRead, split)
		}

		// Second Read blocks inside underlying body.Read while Close runs.
		read2Done := make(chan struct{})
		go func() {
			defer close(read2Done)
			buf2 := make([]byte, len(gzippedSample)-split)
			_, _ = wrapped.Read(buf2)
		}()
		<-entered2

		if errClose := wrapped.Close(); errClose != nil {
			t.Fatalf("Close error = %v", errClose)
		}

		obsBody.mu.Lock()
		doneCh := obsBody.doneCh
		obsBody.mu.Unlock()
		if doneCh == nil {
			t.Fatal("expected decoder goroutine to have started on chunk 1")
		}
		select {
		case <-doneCh:
		default:
			t.Fatal("decoder goroutine did not exit before Close returned")
		}

		close(release2)
		select {
		case <-read2Done:
		case <-time.After(3 * time.Second):
			t.Fatal("second Read did not return after release")
		}
		if got := doneCalls.Load(); got != 1 {
			t.Fatalf("doneCalls = %d, want 1", got)
		}
	})
}
