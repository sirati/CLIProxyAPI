package executor

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// antigravityRiskIdentity is the privacy-preserving identity of one attempt.
type antigravityRiskIdentity struct {
	credentialHash string
	networkHash    string
	clientClass    string
}

func (e *AntigravityExecutor) riskConfig() *config.Config {
	if e == nil {
		return nil
	}
	return e.cfg
}

func (e *AntigravityExecutor) antigravityRiskIdentity(ctx context.Context, auth *cliproxyauth.Auth, clientHeaders http.Header) antigravityRiskIdentity {
	userAgent := internallogging.GetClientRequestMetadata(ctx).UserAgent
	if userAgent == "" && clientHeaders != nil {
		userAgent = clientHeaders.Get("User-Agent")
	}
	return antigravityRiskIdentity{
		credentialHash: riskguard.CredentialHash(antigravityAuthID(auth)),
		networkHash:    riskguard.NetworkHash(antigravityProxyURL(ctx, e.riskConfig(), auth)),
		clientClass:    riskguard.ClientClass(userAgent),
	}
}

// checkAntigravityNetworkQuarantine refuses a call locally when the network
// identity behind auth is quarantined by the risk-guard breaker.
func (e *AntigravityExecutor) checkAntigravityNetworkQuarantine(ctx context.Context, auth *cliproxyauth.Auth, clientHeaders http.Header) error {
	identity := e.antigravityRiskIdentity(ctx, auth, clientHeaders)
	if quarantine, quarantined := riskguard.DefaultBreaker().Quarantined(identity.networkHash); quarantined {
		retryAfter := quarantine.Until.Sub(riskguard.Now())
		return statusErr{
			code:               http.StatusServiceUnavailable,
			msg:                fmt.Sprintf("antigravity: network identity %s quarantined until %s after %s", identity.networkHash, quarantine.Until.UTC().Format(time.RFC3339), quarantine.Reason),
			retryAfter:         &retryAfter,
			transientTransport: true,
			riskClass:          riskguard.ClassNetworkQuarantine,
		}
	}
	return nil
}

// admitAntigravityRiskAttempt runs the local risk admission for one upstream
// attempt, after the final payload is built and before any upstream traffic:
// the per-request attempt cap, the network breaker, and the per-credential
// limits. A refusal makes no upstream call. On success it records the attempt
// on the request counter and the risk metadata on the usage reporter, and
// returns a release function that ends the in-flight slot.
func (e *AntigravityExecutor) admitAntigravityRiskAttempt(ctx context.Context, auth *cliproxyauth.Auth, requestPayload []byte, clientHeaders http.Header, reporter *helps.UsageReporter) (func(), error) {
	settings := riskguard.SettingsFromConfig(e.riskConfig())
	identity := e.antigravityRiskIdentity(ctx, auth, clientHeaders)
	authID := antigravityAuthID(auth)
	attempts := riskguard.RequestAttemptsFrom(ctx)
	noop := func() {}

	if settings.MaxAttemptsPerRequest > 0 && attempts.Count() >= settings.MaxAttemptsPerRequest {
		log.Warnf("antigravity risk guard: request reached max-attempts-per-request=%d; refusing another upstream attempt (credential=%s client=%s)",
			settings.MaxAttemptsPerRequest, identity.credentialHash, identity.clientClass)
		return noop, statusErr{
			code:          http.StatusTooManyRequests,
			msg:           fmt.Sprintf("antigravity: per-request upstream attempt limit (%d) reached", settings.MaxAttemptsPerRequest),
			requestScoped: true,
			requestStop:   true,
			riskClass:     riskguard.ClassLocalLimit,
		}
	}

	if errQuarantine := e.checkAntigravityNetworkQuarantine(ctx, auth, clientHeaders); errQuarantine != nil {
		return noop, errQuarantine
	}

	firstSeen, knownAge := time.Time{}, false
	if auth != nil {
		firstSeen, knownAge = riskguard.FirstSeen(auth.Metadata)
	}
	now := riskguard.Now()
	limits, warm := settings.LimitsFor(firstSeen, knownAge, now)
	release, decision := riskguard.DefaultLimiter().Admit(authID, limits, int64(len(requestPayload)/4))
	if !decision.OK {
		retryAfter := decision.RetryAfter
		log.Debugf("antigravity risk guard: credential %s refused locally by %s (warmup=%t), retry after %s", identity.credentialHash, decision.Reason, warm, retryAfter)
		return noop, statusErr{
			code:               http.StatusTooManyRequests,
			msg:                fmt.Sprintf("antigravity: credential limit %s reached", decision.Reason),
			retryAfter:         &retryAfter,
			transientTransport: true,
			riskClass:          riskguard.ClassLocalLimit,
		}
	}

	retryNumber, reason := attempts.Begin(authID)
	meta := usage.RiskMetadata{
		CredentialHash:   identity.credentialHash,
		CredentialWarmup: warm,
		NetworkHash:      identity.networkHash,
		ClientClass:      identity.clientClass,
		PromptHash:       helps.AntigravityPromptFingerprint(requestPayload),
		RetryNumber:      retryNumber,
		SelectionReason:  reason,
	}
	if knownAge {
		meta.CredentialFirstSeen = firstSeen.UTC().Format(time.RFC3339)
		if age := now.Sub(firstSeen); age > 0 {
			meta.CredentialAgeSeconds = int64(age / time.Second)
		}
	}
	reporter.SetRiskMetadata(meta)
	return release, nil
}

// applyAntigravityRiskGuards applies the configured guards to a classified
// upstream failure: it records the credential-scoped event, feeds the network
// breaker, turns a fingerprint-like 429 into a request stop when configured,
// and attaches terminal trace metadata. It returns err with the adjustments.
func (e *AntigravityExecutor) applyAntigravityRiskGuards(ctx context.Context, auth *cliproxyauth.Auth, err statusErr) statusErr {
	class := err.riskClass
	if class == riskguard.ClassNone {
		return err
	}
	settings := riskguard.SettingsFromConfig(e.riskConfig())
	authID := antigravityAuthID(auth)
	identity := e.antigravityRiskIdentity(ctx, auth, nil)
	riskguard.RequestAttemptsFrom(ctx).RecordClass(class)
	riskguard.DefaultEvents().Record(authID, class)
	requestID := internallogging.GetRequestID(ctx)

	switch {
	case class == riskguard.ClassFingerprint:
		action := "legacy soft retry"
		if settings.StopOnFingerprint429 {
			err.requestStop = true
			err.requestScoped = true
			err.retryAfter = nil
			action = "request stopped without rotation or cooldown"
		}
		log.Warnf("antigravity risk guard: fingerprint-like 429 RESOURCE_EXHAUSTED (class=%s credential=%s network=%s client=%s request=%s); %s",
			class, identity.credentialHash, identity.networkHash, identity.clientClass, requestID, action)
		riskguard.DefaultBreaker().RecordFingerprint429(identity.networkHash, identity.credentialHash, settings.Breaker)
	case class == riskguard.ClassTOSViolation:
		err.terminalRequestID = requestID
		log.Warnf("antigravity risk guard: terminal account error (class=%s credential=%s network=%s client=%s request=%s trace=%s); credential disabled, siblings untouched",
			class, identity.credentialHash, identity.networkHash, identity.clientClass, requestID, err.terminalTraceID)
		riskguard.DefaultBreaker().RecordTerminal(identity.networkHash, identity.credentialHash, class, settings.Breaker)
	case class == riskguard.ClassPermissionDenied:
		log.Warnf("antigravity risk guard: 403 PERMISSION_DENIED (class=%s credential=%s network=%s client=%s request=%s); quarantining shared network",
			class, identity.credentialHash, identity.networkHash, identity.clientClass, requestID)
		riskguard.DefaultBreaker().RecordTerminal(identity.networkHash, identity.credentialHash, class, settings.Breaker)
	case class == riskguard.ClassValidationRequired:
		err.terminalRequestID = requestID
		log.Warnf("antigravity risk guard: account verification/sign-in required (class=%s credential=%s network=%s client=%s request=%s trace=%s); credential cooled on first hit or disabled on repeat, shared network not quarantined",
			class, identity.credentialHash, identity.networkHash, identity.clientClass, requestID, err.terminalTraceID)
	case class == riskguard.ClassNetworkLocation:
		log.Warnf("antigravity risk guard: upstream rejected the proxy location (credential=%s network=%s request=%s); credential not cooled, network held for %s",
			identity.credentialHash, identity.networkHash, requestID, riskguard.LocationHold)
		riskguard.DefaultBreaker().HoldNetwork(identity.networkHash, identity.credentialHash, class, riskguard.LocationHold)
	default:
		log.Debugf("antigravity risk guard: upstream failure class=%s credential=%s network=%s", class, identity.credentialHash, identity.networkHash)
	}
	return err
}
