package peer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

// TailscaleDevice describes a node reported by tailscaled's LocalAPI.
type TailscaleDevice struct {
	NodeID       string   `json:"node_id"`
	HostName     string   `json:"hostname"`
	DNSName      string   `json:"dns_name"`
	TailscaleIPs []string `json:"tailscale_ips"`
	OS           string   `json:"os,omitempty"`
	Online       bool     `json:"online"`
	Active       bool     `json:"active,omitempty"`
}

// PrimaryIP prefers an IPv4 Tailscale address (100.x.y.z), falling back to the first IP.
func (d TailscaleDevice) PrimaryIP() string {
	for _, raw := range d.TailscaleIPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	for _, raw := range d.TailscaleIPs {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// DisplayName returns a human-friendly name for this Tailscale device.
func (d TailscaleDevice) DisplayName() string {
	if h := strings.TrimSpace(d.HostName); h != "" {
		return h
	}
	if dns := strings.TrimSuffix(strings.TrimSpace(d.DNSName), "."); dns != "" {
		if short, _, ok := strings.Cut(dns, "."); ok && short != "" {
			return short
		}
		return dns
	}
	if ip := d.PrimaryIP(); ip != "" {
		return ip
	}
	return strings.TrimSpace(d.NodeID)
}

// TailscaleStatus is the normalized response from tailscaled /localapi/v0/status.
type TailscaleStatus struct {
	BackendState string            `json:"backend_state"`
	AuthURL      string            `json:"auth_url,omitempty"`
	Self         *TailscaleDevice  `json:"self,omitempty"`
	Peers        []TailscaleDevice `json:"peers"`
	CertDomains  []string          `json:"cert_domains,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
}

// HasHTTPS reports whether Tailscale reports at least one HTTPS CertDomain for this node.
func (s *TailscaleStatus) HasHTTPS() bool {
	if s == nil {
		return false
	}
	return len(s.CertDomains) > 0
}

// HasCertDomain reports whether Tailscale lists domain (case-insensitive, dot-trimmed)
// in CertDomains for automatic Let's Encrypt certificate provisioning.
func (s *TailscaleStatus) HasCertDomain(domain string) bool {
	if s == nil {
		return false
	}
	target := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if target == "" {
		return false
	}
	for _, d := range s.CertDomains {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(d), "."), target) {
			return true
		}
	}
	return false
}

// HasFunnelCapability reports whether Tailscale node capabilities include Funnel.
func (s *TailscaleStatus) HasFunnelCapability() bool {
	if s == nil {
		return false
	}
	for _, capName := range s.Capabilities {
		lower := strings.ToLower(strings.TrimSpace(capName))
		if lower == "funnel" || strings.HasPrefix(lower, "funnel-ports") || strings.Contains(lower, "/cap/funnel") {
			return true
		}
	}
	return false
}

// TailscaleClient queries a dedicated tailscaled LocalAPI.
type TailscaleClient interface {
	Status(ctx context.Context) (*TailscaleStatus, error)
	WhoIs(ctx context.Context, remoteAddr string) (*TailscaleDevice, error)
}

// TailscaleFunnelClient queries status and manages Tailscale Serve/Funnel config via LocalAPI.
type TailscaleFunnelClient interface {
	Status(ctx context.Context) (*TailscaleStatus, error)
	GetServeConfig(ctx context.Context) (*TailscaleServeConfig, string, error)
	SetServeConfig(ctx context.Context, cfg *TailscaleServeConfig, etag string) error
}

// TailscaleCertEnsurer optionally triggers or verifies ACME certificate provisioning via LocalAPI.
type TailscaleCertEnsurer interface {
	EnsureCert(ctx context.Context, domain string) error
}

// TailscaleServeConfig wraps tailscaled's /localapi/v0/serve-config document while
// preserving unknown fields and unrelated routes verbatim.
type TailscaleServeConfig struct {
	Raw map[string]any
}

// NewTailscaleServeConfig constructs an empty ServeConfig document.
func NewTailscaleServeConfig() *TailscaleServeConfig {
	return &TailscaleServeConfig{Raw: make(map[string]any)}
}

func ensureStringMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	created := make(map[string]any)
	parent[key] = created
	return created
}

func stringMap(parent map[string]any, key string) map[string]any {
	if parent == nil {
		return nil
	}
	m, _ := parent[key].(map[string]any)
	return m
}

// HasFunnelProxy reports whether the ServeConfig already routes hostPort "/" over HTTPS Funnel to targetProxy.
func (c *TailscaleServeConfig) HasFunnelProxy(port int, hostPort, targetProxy string) bool {
	if c == nil || c.Raw == nil {
		return false
	}
	portStr := strconv.Itoa(port)
	tcpPort := stringMap(stringMap(c.Raw, "TCP"), portStr)
	httpsOn, _ := tcpPort["HTTPS"].(bool)
	if !httpsOn {
		return false
	}
	webHost := stringMap(stringMap(c.Raw, "Web"), hostPort)
	rootHandler := stringMap(stringMap(webHost, "Handlers"), "/")
	proxyVal, _ := rootHandler["Proxy"].(string)
	if strings.TrimSpace(proxyVal) != strings.TrimSpace(targetProxy) {
		return false
	}
	allowFunnel := stringMap(c.Raw, "AllowFunnel")
	allowed, _ := allowFunnel[hostPort].(bool)
	return allowed
}

// SetFunnelProxy configures HTTPS + Funnel on port/hostPort proxying "/" to targetProxy.
// Returns true if the document was modified.
func (c *TailscaleServeConfig) SetFunnelProxy(port int, hostPort, targetProxy string) bool {
	if c == nil {
		return false
	}
	if c.Raw == nil {
		c.Raw = make(map[string]any)
	}
	targetProxy = strings.TrimSpace(targetProxy)
	hostPort = strings.TrimSpace(hostPort)
	portStr := strconv.Itoa(port)
	changed := false

	tcpMap := ensureStringMap(c.Raw, "TCP")
	tcpEntry := ensureStringMap(tcpMap, portStr)
	if httpsOn, _ := tcpEntry["HTTPS"].(bool); !httpsOn {
		tcpEntry["HTTPS"] = true
		changed = true
	}

	webMap := ensureStringMap(c.Raw, "Web")
	webHost := ensureStringMap(webMap, hostPort)
	handlers := ensureStringMap(webHost, "Handlers")
	rootHandler, _ := handlers["/"].(map[string]any)
	curProxy, _ := rootHandler["Proxy"].(string)
	if len(rootHandler) != 1 || strings.TrimSpace(curProxy) != targetProxy {
		handlers["/"] = map[string]any{"Proxy": targetProxy}
		changed = true
	}

	allowMap := ensureStringMap(c.Raw, "AllowFunnel")
	if allowed, _ := allowMap[hostPort].(bool); !allowed {
		allowMap[hostPort] = true
		changed = true
	}

	return changed
}

// RemoveFunnelProxy removes a previously managed Funnel proxy entry only when its
// "/" handler still points to targetProxy, leaving unrelated routes intact.
// Returns true if the document was modified.
func (c *TailscaleServeConfig) RemoveFunnelProxy(port int, hostPort, targetProxy string) bool {
	if c == nil || c.Raw == nil {
		return false
	}
	targetProxy = strings.TrimSpace(targetProxy)
	hostPort = strings.TrimSpace(hostPort)
	portStr := strconv.Itoa(port)
	webMap := stringMap(c.Raw, "Web")
	webHost := stringMap(webMap, hostPort)
	handlers := stringMap(webHost, "Handlers")
	rootHandler := stringMap(handlers, "/")
	curProxy, _ := rootHandler["Proxy"].(string)
	if strings.TrimSpace(curProxy) != targetProxy {
		return false
	}

	delete(handlers, "/")
	if len(handlers) == 0 {
		delete(webMap, hostPort)
		if allowMap := stringMap(c.Raw, "AllowFunnel"); allowMap != nil {
			delete(allowMap, hostPort)
			if len(allowMap) == 0 {
				delete(c.Raw, "AllowFunnel")
			}
		}
	}
	if len(webMap) == 0 {
		delete(c.Raw, "Web")
	}

	// Clean up TCP[port] if no remaining Web entry uses this port and TCP[port] only sets HTTPS.
	suffix := ":" + portStr
	portInUse := false
	for key := range webMap {
		if strings.HasSuffix(key, suffix) {
			portInUse = true
			break
		}
	}
	if !portInUse {
		if tcpMap := stringMap(c.Raw, "TCP"); tcpMap != nil {
			if tcpEntry := stringMap(tcpMap, portStr); tcpEntry != nil {
				delete(tcpEntry, "HTTPS")
				if len(tcpEntry) == 0 {
					delete(tcpMap, portStr)
				}
			}
			if len(tcpMap) == 0 {
				delete(c.Raw, "TCP")
			}
		}
	}
	return true
}

// LocalTailscaleClient talks to tailscaled over its Unix domain socket.
type LocalTailscaleClient struct {
	socketPath string
	transport  *http.Transport
	httpClient *http.Client
}

// NewLocalTailscaleClient constructs a LocalAPI client targeting socketPath.
func NewLocalTailscaleClient(socketPath string) *LocalTailscaleClient {
	socketPath = strings.TrimSpace(socketPath)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives:   false,
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &LocalTailscaleClient{
		socketPath: socketPath,
		transport:  transport,
		httpClient: &http.Client{Transport: transport},
	}
}

// Close releases idle Unix domain socket connections held by this client.
func (c *LocalTailscaleClient) Close() {
	if c == nil || c.transport == nil {
		return
	}
	c.transport.CloseIdleConnections()
}

type rawTailscalePeer struct {
	ID           string           `json:"ID"`
	HostName     string           `json:"HostName"`
	DNSName      string           `json:"DNSName"`
	TailscaleIPs []string         `json:"TailscaleIPs"`
	OS           string           `json:"OS"`
	Online       bool             `json:"Online"`
	Active       bool             `json:"Active"`
	Capabilities []string         `json:"Capabilities"`
	CapMap       map[string][]any `json:"CapMap"`
}

type rawTailscaleStatus struct {
	BackendState string                      `json:"BackendState"`
	AuthURL      string                      `json:"AuthURL"`
	Self         *rawTailscalePeer           `json:"Self"`
	Peer         map[string]rawTailscalePeer `json:"Peer"`
	CertDomains  []string                    `json:"CertDomains"`
}

type rawTailscaleWhoIs struct {
	Node *struct {
		StableID  string   `json:"StableID"`
		ID        int64    `json:"ID"`
		Name      string   `json:"Name"`
		Addresses []string `json:"Addresses"`
		Hostinfo  *struct {
			Hostname string `json:"Hostname"`
			OS       string `json:"OS"`
		} `json:"Hostinfo"`
	} `json:"Node"`
}

func normalizeRawTailscalePeer(key string, raw rawTailscalePeer) TailscaleDevice {
	nodeID := strings.TrimSpace(raw.ID)
	if nodeID == "" {
		nodeID = strings.TrimSpace(key)
	}
	ips := make([]string, 0, len(raw.TailscaleIPs))
	for _, rawIP := range raw.TailscaleIPs {
		if trimmed := strings.TrimSpace(rawIP); trimmed != "" {
			ips = append(ips, trimmed)
		}
	}
	return TailscaleDevice{
		NodeID:       nodeID,
		HostName:     strings.TrimSpace(raw.HostName),
		DNSName:      strings.TrimSuffix(strings.TrimSpace(raw.DNSName), "."),
		TailscaleIPs: ips,
		OS:           strings.TrimSpace(raw.OS),
		Online:       raw.Online,
		Active:       raw.Active,
	}
}

// Status fetches the current Tailscale daemon state and peer list.
func (c *LocalTailscaleClient) Status(ctx context.Context) (*TailscaleStatus, error) {
	if c == nil || c.socketPath == "" {
		return nil, fmt.Errorf("tailscale socket path is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return nil, fmt.Errorf("build tailscale status request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query tailscale status: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read tailscale status: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tailscale status returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var raw rawTailscaleStatus
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode tailscale status: %w", err)
	}
	out := &TailscaleStatus{
		BackendState: strings.TrimSpace(raw.BackendState),
		AuthURL:      strings.TrimSpace(raw.AuthURL),
		Peers:        make([]TailscaleDevice, 0, len(raw.Peer)),
	}
	for _, domain := range raw.CertDomains {
		if trimmed := strings.TrimSuffix(strings.TrimSpace(domain), "."); trimmed != "" {
			out.CertDomains = append(out.CertDomains, trimmed)
		}
	}
	if raw.Self != nil {
		self := normalizeRawTailscalePeer("self", *raw.Self)
		out.Self = &self
		capSeen := make(map[string]struct{}, len(raw.Self.Capabilities)+len(raw.Self.CapMap))
		for _, capName := range raw.Self.Capabilities {
			trimmed := strings.TrimSpace(capName)
			if trimmed == "" {
				continue
			}
			if _, ok := capSeen[trimmed]; !ok {
				capSeen[trimmed] = struct{}{}
				out.Capabilities = append(out.Capabilities, trimmed)
			}
		}
		for capName := range raw.Self.CapMap {
			trimmed := strings.TrimSpace(capName)
			if trimmed == "" {
				continue
			}
			if _, ok := capSeen[trimmed]; !ok {
				capSeen[trimmed] = struct{}{}
				out.Capabilities = append(out.Capabilities, trimmed)
			}
		}
		sort.Strings(out.Capabilities)
	}
	for k, p := range raw.Peer {
		dev := normalizeRawTailscalePeer(k, p)
		if dev.PrimaryIP() == "" && dev.NodeID == "" {
			continue
		}
		out.Peers = append(out.Peers, dev)
	}
	sort.Slice(out.Peers, func(i, j int) bool {
		if out.Peers[i].Online != out.Peers[j].Online {
			return out.Peers[i].Online
		}
		ni := strings.ToLower(out.Peers[i].DisplayName())
		nj := strings.ToLower(out.Peers[j].DisplayName())
		if ni != nj {
			return ni < nj
		}
		return out.Peers[i].NodeID < out.Peers[j].NodeID
	})
	return out, nil
}

// WhoIs verifies the Tailscale peer identity for an incoming connection RemoteAddr.
func (c *LocalTailscaleClient) WhoIs(ctx context.Context, remoteAddr string) (*TailscaleDevice, error) {
	if c == nil || c.socketPath == "" {
		return nil, fmt.Errorf("tailscale socket path is empty")
	}
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return nil, fmt.Errorf("remote address is empty")
	}
	u := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(remoteAddr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build tailscale whois request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query tailscale whois: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, fmt.Errorf("read tailscale whois: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tailscale whois returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var raw rawTailscaleWhoIs
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode tailscale whois: %w", err)
	}
	if raw.Node == nil {
		return nil, fmt.Errorf("tailscale whois returned no node")
	}
	ips := make([]string, 0, len(raw.Node.Addresses))
	for _, cidr := range raw.Node.Addresses {
		ipPart, _, _ := strings.Cut(strings.TrimSpace(cidr), "/")
		if ipPart != "" {
			ips = append(ips, ipPart)
		}
	}
	nodeID := strings.TrimSpace(raw.Node.StableID)
	if nodeID == "" && raw.Node.ID != 0 {
		nodeID = fmt.Sprintf("%d", raw.Node.ID)
	}
	dev := &TailscaleDevice{
		NodeID:       nodeID,
		DNSName:      strings.TrimSuffix(strings.TrimSpace(raw.Node.Name), "."),
		TailscaleIPs: ips,
		Online:       true,
	}
	if raw.Node.Hostinfo != nil {
		dev.HostName = strings.TrimSpace(raw.Node.Hostinfo.Hostname)
		dev.OS = strings.TrimSpace(raw.Node.Hostinfo.OS)
	}
	return dev, nil
}

// GetServeConfig fetches tailscaled's current Serve/Funnel configuration and its ETag.
func (c *LocalTailscaleClient) GetServeConfig(ctx context.Context) (*TailscaleServeConfig, string, error) {
	if c == nil || c.socketPath == "" {
		return nil, "", fmt.Errorf("tailscale socket path is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/serve-config", nil)
	if err != nil {
		return nil, "", fmt.Errorf("build tailscale serve-config request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("query tailscale serve-config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, "", fmt.Errorf("read tailscale serve-config: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("tailscale serve-config returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return NewTailscaleServeConfig(), etag, nil
	}
	var raw map[string]any
	if errUnmarshal := json.Unmarshal(trimmed, &raw); errUnmarshal != nil {
		return nil, "", fmt.Errorf("decode tailscale serve-config: %w", errUnmarshal)
	}
	if raw == nil {
		raw = make(map[string]any)
	}
	return &TailscaleServeConfig{Raw: raw}, etag, nil
}

// SetServeConfig replaces tailscaled's Serve/Funnel configuration via LocalAPI.
func (c *LocalTailscaleClient) SetServeConfig(ctx context.Context, cfg *TailscaleServeConfig, etag string) error {
	if c == nil || c.socketPath == "" {
		return fmt.Errorf("tailscale socket path is empty")
	}
	raw := map[string]any{}
	if cfg != nil && cfg.Raw != nil {
		raw = cfg.Raw
	}
	payload, errMarshal := json.Marshal(raw)
	if errMarshal != nil {
		return fmt.Errorf("encode tailscale serve-config: %w", errMarshal)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://local-tailscaled.sock/localapi/v0/serve-config", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build tailscale serve-config update: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if trimmedETag := strings.TrimSpace(etag); trimmedETag != "" {
		req.Header.Set("If-Match", trimmedETag)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("update tailscale serve-config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("tailscale serve-config update returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// EnsureCert asks tailscaled to fetch or verify the TLS certificate for domain via LocalAPI.
func (c *LocalTailscaleClient) EnsureCert(ctx context.Context, domain string) error {
	if c == nil || c.socketPath == "" {
		return fmt.Errorf("tailscale socket path is empty")
	}
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return fmt.Errorf("tailscale cert domain is empty")
	}
	endpoint := "http://local-tailscaled.sock/localapi/v0/cert/" + url.PathEscape(domain) + "?type=crt"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build tailscale cert request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request tailscale cert: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("tailscale cert returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
