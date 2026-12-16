package helps

import (
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
)

const (
	googleErrorInfoType   = "type.googleapis.com/google.rpc.ErrorInfo"
	googleRetryInfoType   = "type.googleapis.com/google.rpc.RetryInfo"
	googleQuotaFailureTyp = "type.googleapis.com/google.rpc.QuotaFailure"
)

// antigravityQuotaPhrases are quota or rate-limit phrases that make a 429
// genuine. The bare "Resource has been exhausted (e.g. check quota)." text
// does not match any of them.
var antigravityQuotaPhrases = []string{
	"quota_exhausted",
	"quota exhausted",
	// The quota keywords upstream's decideAntigravity429 also matches.
	"quota_endpoint_exhausted",
	"quota_product_exhausted",
	"quota_recipe_exhausted",
	"exhausted your capacity",
	"exceeded your current quota",
	"quota exceeded",
	"rate limit",
	"rate_limit",
	"individual quota",
	"resets in",
}

var antigravityCapacityPhrases = []string{
	"model_capacity_exhausted",
	"no capacity available",
	"model is overloaded",
	"overloaded",
}

var antigravityLocationPhrases = []string{
	"user location is not supported",
	"location is not supported",
	"location not supported",
	"unsupported_location",
	"unsupported location",
}

// ClassifyAntigravityError classifies an Antigravity upstream failure, given
// either as an HTTP error response or as an HTTP 200 in-band/SSE error frame
// with its embedded status code. Classification happens before any retry or
// credential rotation decision. Array-wrapped Google RPC errors are unwrapped
// first, and the transient TPU serving errors that the executor micro-retries
// count as capacity, never as a fingerprint-like 429.
func ClassifyAntigravityError(statusCode int, headers http.Header, body []byte) riskguard.Class {
	body = UnwrapGoogleRPCErrorObjectBytes(body)
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable:
		if IsAntigravityTPURetryableError(body, nil) {
			return riskguard.ClassCapacity
		}
	}
	switch statusCode {
	case http.StatusForbidden:
		if reason := antigravityErrorInfoReasonMatch(body, func(r string) bool {
			return antigravity.IsTOSViolationReason(r) || r == "VALIDATION_REQUIRED"
		}); reason != "" {
			if antigravity.IsTOSViolationReason(reason) {
				return riskguard.ClassTOSViolation
			}
			return riskguard.ClassValidationRequired
		}
		if IsAntigravityLocationError(statusCode, body) {
			return riskguard.ClassNetworkLocation
		}
		if rpc, okRPC := antigravity.ParseGoogleInBandRPCError(body); okRPC && strings.EqualFold(rpc.RawStatus, "PERMISSION_DENIED") && !rpc.IsScopeInsufficientForHTTPStatus(statusCode) {
			return riskguard.ClassPermissionDenied
		}
	case http.StatusBadRequest:
		if IsAntigravityLocationError(statusCode, body) {
			return riskguard.ClassNetworkLocation
		}
	case http.StatusTooManyRequests:
		return classifyAntigravity429(headers, body)
	case http.StatusServiceUnavailable:
		if antigravityErrorInfoReason(body, "MODEL_CAPACITY_EXHAUSTED") != "" || containsAnyFold(body, antigravityCapacityPhrases) {
			return riskguard.ClassCapacity
		}
	}
	return riskguard.ClassNone
}

func classifyAntigravity429(headers http.Header, body []byte) riskguard.Class {
	if delay, errParse := ParseRetryDelayWithHeaders(headers, body, time.Now()); errParse == nil && delay != nil {
		return riskguard.ClassQuota
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return riskguard.ClassFingerprint
	}
	if !ojson.Valid(trimmed) {
		return riskguard.ClassNone
	}
	errObj := ojson.Get(trimmed, "error")
	if !errObj.Exists() {
		return riskguard.ClassNone
	}
	if status := strings.TrimSpace(errObj.Get("status").String()); status != "" && !strings.EqualFold(status, "RESOURCE_EXHAUSTED") {
		return riskguard.ClassNone
	}
	details := errObj.Get("details")
	if details.IsArray() && len(details.Array()) > 0 {
		for _, detail := range details.Array() {
			switch detail.Get("@type").String() {
			case googleRetryInfoType, googleQuotaFailureTyp:
				return riskguard.ClassQuota
			case googleErrorInfoType:
				reason := strings.ToUpper(strings.TrimSpace(detail.Get("reason").String()))
				switch {
				case strings.Contains(reason, "CAPACITY"):
					return riskguard.ClassCapacity
				case strings.Contains(reason, "QUOTA"), strings.Contains(reason, "RATE_LIMIT"), strings.Contains(reason, "CREDITS"):
					return riskguard.ClassQuota
				}
			}
		}
		// Unknown structured details are not detail-free; keep the legacy path.
		return riskguard.ClassNone
	}
	message := []byte(errObj.Get("message").String())
	switch {
	case containsAnyFold(message, antigravityCapacityPhrases):
		return riskguard.ClassCapacity
	case containsAnyFold(message, antigravityQuotaPhrases):
		return riskguard.ClassQuota
	}
	return riskguard.ClassFingerprint
}

// IsAntigravityLocationError reports a proxy exit-IP geo-location rejection
// ("User location is not supported for the API use." and equivalents). It is
// a network property, not an account problem.
func IsAntigravityLocationError(statusCode int, body []byte) bool {
	if statusCode != http.StatusBadRequest && statusCode != http.StatusForbidden {
		return false
	}
	return containsAnyFold(body, antigravityLocationPhrases)
}

// antigravityErrorInfoReason returns the first ErrorInfo reason in body that
// matches one of reasons (case-insensitive), upper-cased, or "".
func antigravityErrorInfoReason(body []byte, reasons ...string) string {
	return antigravityErrorInfoReasonMatch(body, func(reason string) bool {
		for _, want := range reasons {
			if reason == want {
				return true
			}
		}
		return false
	})
}

func antigravityErrorInfoReasonMatch(body []byte, matchFn func(string) bool) string {
	if len(body) == 0 || !ojson.ValidBytes(body) || matchFn == nil {
		return ""
	}
	match := ""
	for _, path := range []string{"error.details", "details"} {
		ojson.GetBytesNoCopy(body, path).ForEach(func(_, detail ojson.Result) bool {
			if detail.Get("@type").String() != googleErrorInfoType {
				return true
			}
			reason := strings.ToUpper(strings.TrimSpace(detail.Get("reason").String()))
			if matchFn(reason) {
				match = reason
				return false
			}
			return true
		})
		if match != "" {
			return match
		}
	}
	return ""
}

// AntigravityErrorInfoMetadata returns the ErrorInfo metadata value for key
// on the detail whose reason matches, or "".
func AntigravityErrorInfoMetadata(body []byte, reason, key string) string {
	if len(body) == 0 || !ojson.ValidBytes(body) {
		return ""
	}
	value := ""
	ojson.GetBytesNoCopy(body, "error.details").ForEach(func(_, detail ojson.Result) bool {
		if detail.Get("@type").String() != googleErrorInfoType || !strings.EqualFold(strings.TrimSpace(detail.Get("reason").String()), reason) {
			return true
		}
		value = strings.Clone(strings.TrimSpace(detail.Get("metadata." + key).String()))
		return false
	})
	return value
}

// AntigravityPromptFingerprint hashes the system instruction of a final
// Antigravity request payload. Only the hash leaves this function.
func AntigravityPromptFingerprint(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var b strings.Builder
	for _, path := range []string{"request.systemInstruction.parts", "systemInstruction.parts"} {
		ojson.GetBytesNoCopy(payload, path).ForEach(func(_, part ojson.Result) bool {
			if text := part.Get("text"); text.Exists() {
				b.WriteString(text.String())
				b.WriteByte(' ')
			}
			return true
		})
		if b.Len() > 0 {
			break
		}
	}
	return riskguard.PromptHash(b.String())
}

func containsAnyFold(body []byte, phrases []string) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body))
	for _, phrase := range phrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}
