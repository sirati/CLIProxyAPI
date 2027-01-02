package helps

import (
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
)

const bareResourceExhausted = `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`

func TestClassifyAntigravityError(t *testing.T) {
	retryAfter := http.Header{}
	retryAfter.Set("Retry-After", "30")

	cases := []struct {
		name    string
		status  int
		headers http.Header
		body    string
		want    riskguard.Class
	}{
		{"bare RESOURCE_EXHAUSTED is fingerprint-like", 429, nil, bareResourceExhausted, riskguard.ClassFingerprint},
		{"empty 429 body is fingerprint-like", 429, nil, "", riskguard.ClassFingerprint},
		{"empty details array is fingerprint-like", 429, nil, `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED","details":[]}}`, riskguard.ClassFingerprint},
		{"array-wrapped bare RESOURCE_EXHAUSTED is fingerprint-like", 429, nil, "[" + bareResourceExhausted + "]", riskguard.ClassFingerprint},
		{"TPU serving 429 is capacity, not fingerprint", 429, nil, `{"error":{"code":429,"message":"THROTTLED_TASK_LIMIT","status":"RESOURCE_EXHAUSTED"}}`, riskguard.ClassCapacity},
		{"upstream quota keyword is quota", 429, nil, `{"error":{"code":429,"message":"QUOTA_PRODUCT_EXHAUSTED","status":"RESOURCE_EXHAUSTED"}}`, riskguard.ClassQuota},
		{"bare body with Retry-After header is quota", 429, retryAfter, bareResourceExhausted, riskguard.ClassQuota},
		{"QUOTA_EXHAUSTED reason is quota", 429, nil, `{"error":{"code":429,"message":"You have exhausted your capacity on this model.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`, riskguard.ClassQuota},
		{"RATE_LIMIT_EXCEEDED with RetryInfo is quota", 429, nil, `{"error":{"code":429,"message":"Rate limited","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"30s"}]}}`, riskguard.ClassQuota},
		{"RATE_LIMIT_EXCEEDED without retry is still quota", 429, nil, `{"error":{"code":429,"message":"Rate limited","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, riskguard.ClassQuota},
		{"quota wording without details is quota", 429, nil, `{"error":{"code":429,"message":"Individual quota reached. Resets in 155h41m9s","status":"RESOURCE_EXHAUSTED"}}`, riskguard.ClassQuota},
		{"MODEL_CAPACITY_EXHAUSTED 429 is capacity", 429, nil, `{"error":{"code":429,"message":"No capacity available for model","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`, riskguard.ClassCapacity},
		{"MODEL_CAPACITY_EXHAUSTED 503 is capacity", 503, nil, `{"error":{"code":503,"message":"No capacity available","status":"UNAVAILABLE","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED"}]}}`, riskguard.ClassCapacity},
		{"unknown structured detail keeps legacy path", 429, nil, `{"error":{"code":429,"message":"x","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.Help","links":[]}]}}`, riskguard.ClassNone},
		{"non-JSON 429 keeps legacy path", 429, nil, `<html>Too Many Requests</html>`, riskguard.ClassNone},
		{"TOS_VIOLATION 403 is terminal", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION"}]}}`, riskguard.ClassTOSViolation},
		{"TOS_VIOLATION_CONTACT_SUPPORT 403 is terminal", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION_CONTACT_SUPPORT"}]}}`, riskguard.ClassTOSViolation},
		{"WORKSPACE_TOS_VIOLATION_CONTACT_SUPPORT 403 is terminal", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"WORKSPACE_TOS_VIOLATION_CONTACT_SUPPORT"}]}}`, riskguard.ClassTOSViolation},
		{"VALIDATION_REQUIRED 403 is terminal", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"VALIDATION_REQUIRED"}]}}`, riskguard.ClassValidationRequired},
		{"location 400 is network", 400, nil, `{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}`, riskguard.ClassNetworkLocation},
		{"location 403 is network", 403, nil, `{"error":{"code":403,"message":"Location not supported","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"UNSUPPORTED_LOCATION"}]}}`, riskguard.ClassNetworkLocation},
		{"plain 403 PERMISSION_DENIED is permission_denied_403", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`, riskguard.ClassPermissionDenied},
		{"policy 403 PERMISSION_DENIED is permission_denied_403", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SECURITY_POLICY_VIOLATED"}]}}`, riskguard.ClassPermissionDenied},
		{"scope insufficient 403 has no class", 403, nil, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}`, riskguard.ClassNone},
		{"non-JSON 403 has no class", 403, nil, `<html>Forbidden</html>`, riskguard.ClassNone},
		{"plain 400 has no class", 400, nil, `{"error":{"code":400,"message":"bad field","status":"INVALID_ARGUMENT"}}`, riskguard.ClassNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyAntigravityError(tc.status, tc.headers, []byte(tc.body)); got != tc.want {
				t.Fatalf("ClassifyAntigravityError(%d) = %q, want %q", tc.status, got, tc.want)
			}
		})
	}
}

func TestAntigravityPromptFingerprintUsesSystemInstructionOnly(t *testing.T) {
	a := []byte(`{"request":{"systemInstruction":{"parts":[{"text":"You are OpenCode"}]},"contents":[{"role":"user","parts":[{"text":"one"}]}]}}`)
	b := []byte(`{"request":{"systemInstruction":{"parts":[{"text":"you are opencode"}]},"contents":[{"role":"user","parts":[{"text":"two"}]}]}}`)
	if got := AntigravityPromptFingerprint(a); got == "" || got != AntigravityPromptFingerprint(b) {
		t.Fatalf("fingerprints differ for equivalent system instructions: %q vs %q", got, AntigravityPromptFingerprint(b))
	}
	if AntigravityPromptFingerprint([]byte(`{"request":{"contents":[]}}`)) != "" {
		t.Fatal("payload without system instruction must have no fingerprint")
	}
}
