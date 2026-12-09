package antigravity

import (
	"net/http"
	"strings"

	"github.com/MoeForge/moego/ojson"
)

const googleRPCErrorInfoType = "type.googleapis.com/google.rpc.ErrorInfo"

// GoogleRPCErrorInfo represents a typed upstream detail or a legacy denial.
type GoogleRPCErrorInfo struct {
	Reason   string
	Domain   string
	Metadata ojson.Result
	Untyped  bool // Denial only; no trusted domain or metadata.
}

func (info GoogleRPCErrorInfo) IsAICodeDomain() bool {
	return info.Domain == "aicode.googleapis.com"
}

// DenialPriority orders representative denial reasons without changing which
// details are terminal. Safety denials outrank ordinary credential failures,
// and a refreshable expiry never hides a different terminal detail.
func (info GoogleRPCErrorInfo) DenialPriority() int {
	var priority int
	if IsTOSViolationReason(info.Reason) {
		priority = 30
	} else {
		switch info.Reason {
		case "AI_POLICY_REQUIRED", "AI_POLICY_SOFT_BLOCK_BANNER", "AI_POLICY_SOFT_BLOCK_CLI", "VALIDATION_REQUIRED", "SECURITY_POLICY_VIOLATED",
			"ACCOUNT_SUSPENDED", "SERVICE_SUSPENDED", "USER_SUSPENDED", "USER_DISABLED", "ACCOUNT_DISABLED":
			priority = 20
		case "PROJECT_DISABLED":
			priority = 15
		case "CONSUMER_INVALID", "AUTH_FAILED", "UNAUTHENTICATED":
			priority = 5
		case "ACCESS_TOKEN_EXPIRED":
			priority = 0
		default:
			priority = 10
		}
	}
	if info.IsAICodeDomain() {
		priority++
	}
	return priority
}

// VisitGoogleRPCErrorInfo visits typed details and allowlisted legacy denial
// reasons from upstream error envelopes, never messages or unrelated detail types.
func VisitGoogleRPCErrorInfo(body []byte, visit func(GoogleRPCErrorInfo)) {
	if !ojson.ValidBytes(body) {
		return
	}
	root := ojson.ParseBytes(body)
	visitObject := func(obj ojson.Result) {
		if !obj.IsObject() {
			return
		}
		for _, path := range []string{"error.details", "response.error.details", "details"} {
			details := obj.Get(path)
			if !details.IsArray() {
				continue
			}
			for _, detail := range details.Array() {
				reason := strings.ToUpper(strings.TrimSpace(detail.Get("reason").Str))
				typ := detail.Get("@type")
				if !typ.Exists() {
					if IsStrictAICodeDenialReason(reason) {
						visit(GoogleRPCErrorInfo{Reason: reason, Untyped: true})
					}
					continue
				}
				if typ.Type != ojson.String || typ.Str != googleRPCErrorInfoType {
					continue
				}
				info := GoogleRPCErrorInfo{
					Reason:   reason,
					Domain:   detail.Get("domain").Str,
					Metadata: detail.Get("metadata"),
				}
				visit(info)
				if info.Reason != "SERVICE_SUSPENDED" && strings.TrimSpace(info.Metadata.Get("service_suspended_enforcement_id").Str) != "" {
					info.Reason = "SERVICE_SUSPENDED"
					visit(info)
				}
			}
		}
	}
	if root.IsArray() {
		for _, obj := range root.Array() {
			visitObject(obj)
		}
		return
	}
	visitObject(root)
}

// GoogleRPCErrorInfoSummary retains every strict reason while selecting the
// canonical AICode detail for scope and location metadata when one is present.
type GoogleRPCErrorInfoSummary struct {
	HasErrorInfo        bool
	Reasons             []string
	StrictDenialReason  string
	ScopeInsufficient   bool
	LocationNotEligible bool
	DetectedLocation    string
}

func SummarizeGoogleRPCErrorInfo(body []byte) GoogleRPCErrorInfoSummary {
	var out GoogleRPCErrorInfoSummary
	hasAICodeDomain := false
	bestDenialPriority := -1
	VisitGoogleRPCErrorInfo(body, func(info GoogleRPCErrorInfo) {
		if IsStrictAICodeDenialReason(info.Reason) && info.DenialPriority() > bestDenialPriority {
			out.StrictDenialReason = strings.Clone(info.Reason)
			bestDenialPriority = info.DenialPriority()
		}
		if info.Untyped {
			return
		}
		out.HasErrorInfo = true
		if info.Reason != "" {
			out.Reasons = append(out.Reasons, strings.Clone(info.Reason))
		}
		if info.IsAICodeDomain() && !hasAICodeDomain {
			hasAICodeDomain = true
			out.ScopeInsufficient, out.LocationNotEligible, out.DetectedLocation = false, false, ""
		}
		if hasAICodeDomain && !info.IsAICodeDomain() {
			return
		}
		switch info.Reason {
		case "ACCESS_TOKEN_SCOPE_INSUFFICIENT", "INVALID_SCOPE":
			out.ScopeInsufficient = true
		case "LOCATION_NOT_ELIGIBLE":
			out.LocationNotEligible = true
			if out.DetectedLocation == "" {
				out.DetectedLocation = strings.Clone(strings.TrimSpace(info.Metadata.Get("detected_location").Str))
			}
		}
	})
	if out.StrictDenialReason != "" {
		out.ScopeInsufficient, out.LocationNotEligible, out.DetectedLocation = false, false, ""
	}
	return out
}

// IsGenericNotFoundError reports whether an upstream HTTP 404 response is
// Google Cloud Code's generic NOT_FOUND ("Requested entity was not found.")
// without any typed ErrorInfo reason or explicit model-not-found message.
// Cloud Code emits this transiently on valid, active models (including
// mid-session), so it must not trigger a 12-hour model cooldown on healthy
// credentials.
func IsGenericNotFoundError(statusCode int, body []byte) bool {
	if statusCode != http.StatusNotFound || len(body) == 0 || !ojson.ValidBytes(body) {
		return false
	}
	root := ojson.ParseBytes(body)
	var errObj ojson.Result
	findErr := func(obj ojson.Result) bool {
		if !obj.IsObject() {
			return false
		}
		for _, path := range []string{"error", "response.error"} {
			cand := obj.Get(path)
			if cand.IsObject() {
				errObj = cand
				return true
			}
		}
		return false
	}
	if root.IsArray() {
		for _, elem := range root.Array() {
			if findErr(elem) {
				break
			}
		}
	} else {
		findErr(root)
	}
	if !errObj.IsObject() {
		return false
	}
	if status := strings.TrimSpace(errObj.Get("status").String()); status != "" && !strings.EqualFold(status, "NOT_FOUND") {
		return false
	}
	if codeRes := errObj.Get("code"); codeRes.Exists() && codeRes.Type != ojson.Null {
		code := int(codeRes.Int())
		if code != http.StatusNotFound && code != 5 {
			return false
		}
	}
	msg := strings.TrimRight(strings.ToLower(strings.TrimSpace(errObj.Get("message").String())), ".! ")
	if msg != "requested entity was not found" {
		return false
	}
	hasReason := false
	VisitGoogleRPCErrorInfo(body, func(info GoogleRPCErrorInfo) {
		if strings.TrimSpace(info.Reason) != "" {
			hasReason = true
		}
	})
	return !hasReason
}
