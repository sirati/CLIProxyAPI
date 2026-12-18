package antigravityrelay

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	controlPlaneCacheTTLBase   = 10 * time.Minute
	controlPlaneCacheTTLJitter = 3 * time.Minute
	controlPlaneCacheMaxItems  = 128
)

type cachedControlResponse struct {
	header    http.Header
	body      []byte
	expiresAt time.Time
}

var (
	controlCacheMu      sync.Mutex
	controlCacheEntries = map[string]cachedControlResponse{}
	controlCacheTTLFunc = defaultControlPlaneCacheTTL
)

func defaultControlPlaneCacheTTL() time.Duration {
	const spanMs = int64(2*controlPlaneCacheTTLJitter/time.Millisecond) + 1
	offsetMs := int64(0)
	if n, err := rand.Int(rand.Reader, big.NewInt(spanMs)); err == nil {
		offsetMs = n.Int64() - int64(controlPlaneCacheTTLJitter/time.Millisecond)
	}
	return controlPlaneCacheTTLBase + time.Duration(offsetMs)*time.Millisecond
}

// IsCacheableControlPlaneCall reports whether a GET request with an empty body
// to (api, call) is a read-only per-credential configuration/license fetch that
// can be cached across idle CLI instances to avoid spamming upstream every minute.
func IsCacheableControlPlaneCall(api, call string) bool {
	if api != APIAICode {
		return false
	}
	switch strings.TrimSpace(call) {
	case MethodFetchConfig, MethodFetchLicenses:
		return true
	default:
		return false
	}
}

func controlPlaneCacheKey(authID, api, call, rawQuery string) string {
	return strings.TrimSpace(authID) + "\x00" + strings.TrimSpace(api) + "\x00" + strings.TrimSpace(call) + "\x00" + strings.TrimSpace(rawQuery)
}

// LookupControlPlaneCache returns a cached 200 OK response for a cacheable
// control-plane GET call if an unexpired entry exists for authID.
func LookupControlPlaneCache(authID, api, call, rawQuery string, now time.Time) (http.Header, []byte, bool) {
	if strings.TrimSpace(authID) == "" || !IsCacheableControlPlaneCall(api, call) {
		return nil, nil, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := controlPlaneCacheKey(authID, api, call, rawQuery)
	controlCacheMu.Lock()
	defer controlCacheMu.Unlock()
	entry, ok := controlCacheEntries[key]
	if !ok {
		return nil, nil, false
	}
	if !entry.expiresAt.After(now) {
		delete(controlCacheEntries, key)
		return nil, nil, false
	}
	return entry.header.Clone(), bytes.Clone(entry.body), true
}

// StoreControlPlaneCache caches a successful 200 OK control-plane GET response
// for authID using a randomized millisecond-precision TTL (10m +/- 3m).
func StoreControlPlaneCache(authID, api, call, rawQuery string, header http.Header, body []byte, now time.Time) {
	if strings.TrimSpace(authID) == "" || !IsCacheableControlPlaneCall(api, call) || len(body) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	ttl := defaultControlPlaneCacheTTL()
	if controlCacheTTLFunc != nil {
		ttl = controlCacheTTLFunc()
	}
	if ttl <= 0 {
		return
	}
	key := controlPlaneCacheKey(authID, api, call, rawQuery)
	clonedHeader := make(http.Header, len(header))
	for k, vals := range header {
		clonedHeader[k] = append([]string(nil), vals...)
	}
	controlCacheMu.Lock()
	defer controlCacheMu.Unlock()
	if len(controlCacheEntries) >= controlPlaneCacheMaxItems {
		for k, v := range controlCacheEntries {
			if !v.expiresAt.After(now) {
				delete(controlCacheEntries, k)
			}
		}
		if len(controlCacheEntries) >= controlPlaneCacheMaxItems {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range controlCacheEntries {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(controlCacheEntries, oldestKey)
			}
		}
	}
	controlCacheEntries[key] = cachedControlResponse{
		header:    clonedHeader,
		body:      bytes.Clone(body),
		expiresAt: now.Add(ttl),
	}
}

// ClearControlPlaneCacheForTest resets the control-plane response cache.
func ClearControlPlaneCacheForTest() {
	controlCacheMu.Lock()
	controlCacheEntries = map[string]cachedControlResponse{}
	controlCacheMu.Unlock()
}
