package peer

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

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
	Self         *TailscaleDevice  `json:"self,omitempty"`
	Peers        []TailscaleDevice `json:"peers"`
}

// TailscaleClient queries a dedicated tailscaled LocalAPI.
type TailscaleClient interface {
	Status(ctx context.Context) (*TailscaleStatus, error)
	WhoIs(ctx context.Context, remoteAddr string) (*TailscaleDevice, error)
}

// LocalTailscaleClient talks to tailscaled over its Unix domain socket.
type LocalTailscaleClient struct {
	socketPath string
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
		DisableKeepAlives: false,
	}
	return &LocalTailscaleClient{
		socketPath: socketPath,
		httpClient: &http.Client{Transport: transport},
	}
}

type rawTailscalePeer struct {
	ID           string   `json:"ID"`
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	OS           string   `json:"OS"`
	Online       bool     `json:"Online"`
	Active       bool     `json:"Active"`
}

type rawTailscaleStatus struct {
	BackendState string                      `json:"BackendState"`
	Self         *rawTailscalePeer           `json:"Self"`
	Peer         map[string]rawTailscalePeer `json:"Peer"`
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
		Peers:        make([]TailscaleDevice, 0, len(raw.Peer)),
	}
	if raw.Self != nil {
		self := normalizeRawTailscalePeer("self", *raw.Self)
		out.Self = &self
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
