package antigravity

import (
	"net/http"
	"testing"
)

func TestIsAntigravityTransientNotFoundErrorCases(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{
			name:   "cloud code generic 404 object",
			status: http.StatusNotFound,
			body:   `{ "error": { "code": 404, "message": "Requested entity was not found.", "status": "NOT_FOUND" } }`,
			want:   true,
		},
		{
			name:   "cloud code generic 404 array wrapped",
			status: http.StatusNotFound,
			body:   `[{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}]`,
			want:   true,
		},
		{
			name:   "cloud code generic 404 response wrapper with grpc code 5",
			status: http.StatusNotFound,
			body:   `{"response":{"error":{"code":5,"message":"Requested entity was not found","status":"NOT_FOUND"}}}`,
			want:   true,
		},
		{
			name:   "explicit model not found message stays false",
			status: http.StatusNotFound,
			body:   `{"error":{"code":404,"message":"model not found","status":"NOT_FOUND"}}`,
			want:   false,
		},
		{
			name:   "typed ErrorInfo reason stays false",
			status: http.StatusNotFound,
			body:   `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_NOT_FOUND","domain":"cloudcode-pa.googleapis.com"}]}}`,
			want:   false,
		},
		{
			name:   "non-404 status stays false",
			status: http.StatusServiceUnavailable,
			body:   `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`,
			want:   false,
		},
		{
			name:   "non-json body stays false",
			status: http.StatusNotFound,
			body:   `Requested entity was not found.`,
			want:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAntigravityTransientNotFoundError(tc.status, []byte(tc.body)); got != tc.want {
				t.Fatalf("IsAntigravityTransientNotFoundError(%d, %q) = %v, want %v", tc.status, tc.body, got, tc.want)
			}
		})
	}
}
