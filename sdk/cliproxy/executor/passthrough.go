package executor

import "net/http"

// PassthroughRequest is a client request that an executor forwards to its
// upstream as it is, with only the selected credential's authorization
// swapped in. The auth manager runs it through the same selection, session
// affinity, cooldown, retry and result bookkeeping as any other request; only
// the executor's protocol translation and payload rules are skipped, because a
// passthrough client speaks the upstream protocol itself.
//
// Request.Payload and Options.OriginalRequest stay empty for a passthrough
// request, so session identity comes only from Options.Headers and nothing in
// the selection path parses or rewrites the client's body.
type PassthroughRequest struct {
	// Method is the HTTP method of the client request.
	Method string
	// API names the upstream API the executor sends the call to. Its values
	// are executor specific.
	API string
	// Call is the upstream method the executor appends to the API's base URL.
	Call string
	// RawQuery is the client's query string without client credentials.
	RawQuery string
	// Header holds the client's request headers; the executor decides which
	// of them it forwards.
	Header http.Header
	// Body is the client's request body.
	Body []byte
	// CascadeID, RootCascadeID, and SessionID cache the conversation identifiers
	// extracted from Body so long-lived streaming result hooks can drop Body once
	// streaming starts without losing conversation, generate, or ban tracking.
	CascadeID     string
	RootCascadeID string
	SessionID     string
	// Response, when set, receives the status and headers of the upstream
	// answer the executor returns as a success.
	Response func(status int, header http.Header)
}

// UpstreamResponseError is implemented by errors of a passthrough request that
// carry the upstream answer, so the caller can pass its status, headers and
// body on unchanged.
type UpstreamResponseError interface {
	error
	UpstreamResponse() (status int, header http.Header, body []byte)
}
