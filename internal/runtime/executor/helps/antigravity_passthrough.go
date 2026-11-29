package helps

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"sync"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// relayCopyLimit bounds the copy of a relayed response kept for parsing; a
// larger response is passed through without being parsed.
const relayCopyLimit = 16 << 20

// ObserveRelayBody returns body unchanged to its reader while keeping a copy.
// When the body ends (EOF or Close) done gets the copy on the goroutine that
// read or closed it, before that Read or Close returns, so the reader can act
// on what done found; done hands slow parsing to another goroutine. complete
// reports whether EOF was reached.
func ObserveRelayBody(body io.ReadCloser, done func(copied []byte, complete bool)) io.ReadCloser {
	if body == nil || done == nil {
		return body
	}
	return &relayObservedBody{body: body, done: done}
}

type relayObservedBody struct {
	body     io.ReadCloser
	copied   bytes.Buffer
	overflow bool
	done     func([]byte, bool)
	once     sync.Once
}

func (b *relayObservedBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if n > 0 && !b.overflow {
		if b.copied.Len()+n > relayCopyLimit {
			b.overflow = true
			b.copied = bytes.Buffer{}
		} else {
			b.copied.Write(p[:n])
		}
	}
	if err == io.EOF {
		b.finish(true)
	}
	return n, err
}

func (b *relayObservedBody) Close() error {
	errClose := b.body.Close()
	b.finish(false)
	return errClose
}

func (b *relayObservedBody) finish(complete bool) {
	b.once.Do(func() {
		if b.overflow {
			return
		}
		b.done(b.copied.Bytes(), complete)
	})
}

// DecodeRelayBody undoes a gzip Content-Encoding of a relayed body copy.
func DecodeRelayBody(body []byte, contentEncoding string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
		return body, true
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		decoded, err := io.ReadAll(io.LimitReader(reader, relayCopyLimit))
		if err != nil && len(decoded) == 0 {
			return nil, false
		}
		return decoded, true
	}
	return nil, false
}

// RelayUsage reads the token usage of a relayed generateContent answer: the
// last usageMetadata of a server-sent event stream, or that of a single JSON
// response.
func RelayUsage(body []byte, stream bool) (usage.Detail, bool) {
	if !stream {
		detail := ParseAntigravityUsage(body)
		return detail, detail.TotalTokens > 0 || detail.InputTokens > 0 || detail.OutputTokens > 0
	}
	var last usage.Detail
	found := false
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), relayCopyLimit)
	for scanner.Scan() {
		line := scanner.Bytes()
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("data:")) {
			continue
		}
		if detail, ok := ParseAntigravityStreamUsage(line); ok {
			last, found = detail, true
		}
	}
	return last, found
}

// RelayErrorFrame returns the error payload of a relayed generateContent
// answer that the upstream sent with HTTP 200: the JSON body itself when it
// has a top-level "error", or the data of the first server-sent event that
// has one. It returns nil when the answer carries no error.
func RelayErrorFrame(body []byte, stream bool) []byte {
	if !stream {
		if relayPayloadHasError(body) {
			return body
		}
		return nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), relayCopyLimit)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		if payload := bytes.TrimSpace(line[len("data:"):]); relayPayloadHasError(payload) {
			return bytes.Clone(payload)
		}
	}
	return nil
}

func relayPayloadHasError(payload []byte) bool {
	if len(payload) == 0 || !ojson.ValidBytes(payload) {
		return false
	}
	errorResult := ojson.GetBytesNoCopy(payload, "error")
	return errorResult.Exists() && errorResult.Type != ojson.Null
}
