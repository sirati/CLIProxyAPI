package helps

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const (
	antigravityRelay400CaptureDirName   = "cliproxyapi-relay-400"
	antigravityRelay400CaptureMaxFiles  = 10
	antigravityRelay400CaptureBodyLimit = 2 << 20
)

var (
	antigravityRelay400CaptureMu      sync.Mutex
	antigravityRelay400CaptureDirFunc = defaultAntigravityRelay400CaptureDir
)

func defaultAntigravityRelay400CaptureDir() string {
	return filepath.Join(os.TempDir(), antigravityRelay400CaptureDirName)
}

// SetAntigravityRelay400CaptureDirForTest overrides the relay 400 capture
// directory for tests and returns a restore callback.
func SetAntigravityRelay400CaptureDirForTest(dir string) func() {
	antigravityRelay400CaptureMu.Lock()
	prev := antigravityRelay400CaptureDirFunc
	antigravityRelay400CaptureDirFunc = func() string { return dir }
	antigravityRelay400CaptureMu.Unlock()
	return func() {
		antigravityRelay400CaptureMu.Lock()
		antigravityRelay400CaptureDirFunc = prev
		antigravityRelay400CaptureMu.Unlock()
	}
}

// AntigravityRelayPrepareTrace records which isolation stages mutated a
// relayed request without logging any credentials or tokens.
type AntigravityRelayPrepareTrace struct {
	Mutated                bool     `json:"mutated"`
	MutatedProject         bool     `json:"mutated_project,omitempty"`
	MutatedIDs             bool     `json:"mutated_ids,omitempty"`
	MutatedSignatures      bool     `json:"mutated_signatures,omitempty"`
	MutatedCredits         bool     `json:"mutated_credits,omitempty"`
	RawProject             string   `json:"raw_project,omitempty"`
	PreparedProject        string   `json:"prepared_project,omitempty"`
	RawUserProjectHeader   string   `json:"raw_user_project_header,omitempty"`
	PreparedUserProjectHdr string   `json:"prepared_user_project_header,omitempty"`
	RawRequestID           string   `json:"raw_request_id,omitempty"`
	PreparedRequestID      string   `json:"prepared_request_id,omitempty"`
	RawSessionID           string   `json:"raw_session_id,omitempty"`
	PreparedSessionID      string   `json:"prepared_session_id,omitempty"`
	HadUnownedSignatures   bool     `json:"had_unowned_signatures,omitempty"`
	RawSignatureCount      int      `json:"raw_signature_count,omitempty"`
	PreparedSignatureCount int      `json:"prepared_signature_count,omitempty"`
	StrippedCreditFields   []string `json:"stripped_credit_fields,omitempty"`
}

// AntigravityRelay400Capture stores the full sanitized request/response
// context of an Antigravity relay HTTP 400 or in-band 400 failure.
type AntigravityRelay400Capture struct {
	Timestamp                string                       `json:"timestamp"`
	AuthID                   string                       `json:"auth_id"`
	API                      string                       `json:"api"`
	Call                     string                       `json:"call"`
	Model                    string                       `json:"model"`
	Stream                   bool                         `json:"stream"`
	Complete                 bool                         `json:"complete"`
	CrossAccount             bool                         `json:"cross_account"`
	HTTPStatus               int                          `json:"http_status"`
	ErrorStatus              int                          `json:"error_status"`
	RPCStatus                string                       `json:"rpc_status,omitempty"`
	TraceID                  string                       `json:"trace_id,omitempty"`
	SherlogLink              string                       `json:"sherlog_link,omitempty"`
	Usage                    *usage.Detail                `json:"usage,omitempty"`
	PrepareTrace             AntigravityRelayPrepareTrace `json:"prepare_trace"`
	RequestHeaders           map[string][]string          `json:"request_headers,omitempty"`
	ResponseHeaders          map[string][]string          `json:"response_headers,omitempty"`
	ResponseTrailers         map[string][]string          `json:"response_trailers,omitempty"`
	RequestBodyRawBytes      int                          `json:"request_body_raw_bytes"`
	RequestBodyPreparedBytes int                          `json:"request_body_prepared_bytes"`
	ResponseBodyDecodedBytes int                          `json:"response_body_decoded_bytes"`
	ErrorFrame               string                       `json:"error_frame,omitempty"`
	ResponseBodyDecoded      string                       `json:"response_body_decoded,omitempty"`
	ResponseBodyTruncated    bool                         `json:"response_body_truncated,omitempty"`
	RequestBodyPrepared      string                       `json:"request_body_prepared,omitempty"`
	RequestBodyTruncated     bool                         `json:"request_body_truncated,omitempty"`
}

// SanitizeRelayDiagnosticHeaders returns a copy of header with all auth,
// cookie, and API-key headers redacted so diagnostic snapshots never contain
// credentials.
func SanitizeRelayDiagnosticHeaders(header http.Header) map[string][]string {
	if len(header) == 0 {
		return nil
	}
	out := make(map[string][]string, len(header))
	for k, vals := range header {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isSensitiveRelayHeader(lower) {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		cloned := make([]string, len(vals))
		copy(cloned, vals)
		out[k] = cloned
	}
	return out
}

func isSensitiveRelayHeader(lowerKey string) bool {
	switch lowerKey {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-goog-api-key", "x-auth-token":
		return true
	}
	return strings.Contains(lowerKey, "token") || strings.Contains(lowerKey, "secret") || strings.Contains(lowerKey, "cookie") || strings.Contains(lowerKey, "authorization")
}

// WriteAntigravityRelay400Capture writes capture to a private (0600) JSON file
// in the diagnostic capture directory and prunes older snapshots beyond
// antigravityRelay400CaptureMaxFiles.
func WriteAntigravityRelay400Capture(capture AntigravityRelay400Capture) (string, error) {
	now := time.Now().UTC()
	if capture.Timestamp == "" {
		capture.Timestamp = now.Format(time.RFC3339Nano)
	}
	if len(capture.RequestBodyPrepared) > antigravityRelay400CaptureBodyLimit {
		capture.RequestBodyPrepared = capture.RequestBodyPrepared[:antigravityRelay400CaptureBodyLimit]
		capture.RequestBodyTruncated = true
	}
	if len(capture.ResponseBodyDecoded) > antigravityRelay400CaptureBodyLimit {
		capture.ResponseBodyDecoded = capture.ResponseBodyDecoded[:antigravityRelay400CaptureBodyLimit]
		capture.ResponseBodyTruncated = true
	}
	payload, errMarshal := json.MarshalIndent(capture, "", "  ")
	if errMarshal != nil {
		return "", fmt.Errorf("marshal relay 400 capture: %w", errMarshal)
	}

	antigravityRelay400CaptureMu.Lock()
	defer antigravityRelay400CaptureMu.Unlock()

	dir := antigravityRelay400CaptureDirFunc()
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		return "", fmt.Errorf("create relay 400 capture dir: %w", errMkdir)
	}
	callName := sanitizeCaptureFileToken(capture.Call)
	if callName == "" {
		callName = "relay"
	}
	fileName := fmt.Sprintf("%s-%s-%d.json", now.Format("20060102T150405.000000000Z"), callName, capture.ErrorStatus)
	fullPath := filepath.Join(dir, fileName)
	if errWrite := os.WriteFile(fullPath, payload, 0o600); errWrite != nil {
		return "", fmt.Errorf("write relay 400 capture: %w", errWrite)
	}
	pruneAntigravityRelay400CapturesLocked(dir, antigravityRelay400CaptureMaxFiles)
	return fullPath, nil
}

func sanitizeCaptureFileToken(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func pruneAntigravityRelay400CapturesLocked(dir string, keep int) {
	if keep <= 0 {
		return
	}
	entries, errRead := os.ReadDir(dir)
	if errRead != nil {
		return
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		files = append(files, entry.Name())
	}
	if len(files) <= keep {
		return
	}
	sort.Strings(files)
	for _, old := range files[:len(files)-keep] {
		_ = os.Remove(filepath.Join(dir, old))
	}
}
