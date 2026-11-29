package helps

import "testing"

func TestRelayErrorFrame(t *testing.T) {
	const frame = `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`
	for _, tc := range []struct {
		name   string
		body   string
		stream bool
		want   string
	}{
		{"json error", frame, false, frame},
		{"json answer", `{"response":{"candidates":[]}}`, false, ""},
		{"json null error", `{"error":null,"response":{}}`, false, ""},
		{"stream error after text", "data: {\"response\":{}}\n\ndata: " + frame + "\n\n", true, frame},
		{"stream without error", "data: {\"response\":{}}\n\n", true, ""},
		{"not json", "upstream said no", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(RelayErrorFrame([]byte(tc.body), tc.stream)); got != tc.want {
				t.Fatalf("RelayErrorFrame() = %q, want %q", got, tc.want)
			}
		})
	}
}
