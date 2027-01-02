package peer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const (
	// TailscalePairSessionTTL bounds how long an uncompleted SAS pairing session stays open.
	TailscalePairSessionTTL = 5 * time.Minute

	PairStateIdle              = "idle"
	PairStateWaitingForPeer    = "waiting_for_peer"
	PairStateIncomingRequest   = "incoming_request"
	PairStateVerifyCode        = "verify_code"
	PairStateWaitingForConfirm = "waiting_for_confirm"
	PairStatePaired            = "paired"
	PairStateCancelled         = "cancelled"
	PairStateFailed            = "failed"
)

// TailscalePairInfo is returned by GET /peer/v1/pair/info on a Tailscale peer.
type TailscalePairInfo struct {
	ProtocolVersion  int    `json:"protocol_version"`
	ServerID         string `json:"server_id"`
	Name             string `json:"name"`
	NodeID           string `json:"node_id,omitempty"`
	PeerPort         int    `json:"peer_port"`
	PairingSupported bool   `json:"pairing_supported"`
}

// TailscalePairProposeRequest is exchanged on POST /peer/v1/pair/propose.
type TailscalePairProposeRequest struct {
	ServerID string `json:"server_id"`
	Name     string `json:"name"`
	PeerURL  string `json:"peer_url"`
	PubKey   string `json:"pub_key"`
	Nonce    string `json:"nonce"`
}

// TailscalePairProposeResponse acknowledges a proposal, returning peer DH parameters if already initiated.
type TailscalePairProposeResponse struct {
	Status   string `json:"status"`
	ServerID string `json:"server_id"`
	Name     string `json:"name"`
	PeerURL  string `json:"peer_url,omitempty"`
	PubKey   string `json:"pub_key,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
}

// TailscalePairConfirmRequest carries the SAS code and AEAD-encrypted inbound peer token.
type TailscalePairConfirmRequest struct {
	SASCode    string `json:"sas_code"`
	Ciphertext string `json:"ciphertext"`
	IV         string `json:"iv"`
}

// TailscalePairConfirmResponse acknowledges confirmation and returns the peer's encrypted token once both confirm.
type TailscalePairConfirmResponse struct {
	Status     string `json:"status"`
	SASCode    string `json:"sas_code,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	IV         string `json:"iv,omitempty"`
}

type encryptedPairSecretPayload struct {
	InboundToken string `json:"inbound_token"`
	PeerURL      string `json:"peer_url"`
	ServerID     string `json:"server_id"`
	Name         string `json:"name"`
}

// TailscalePairedResult is delivered to the server callback once both sides confirm the 6-digit SAS code.
type TailscalePairedResult struct {
	PeerID          string
	PeerName        string
	PeerNodeID      string
	PeerServerID    string
	PeerURL         string
	InboundToken    string
	OutboundToken   string
	ExposeProviders []string
}

// TailscalePairSessionView is the management API snapshot of one pairing session.
type TailscalePairSessionView struct {
	PeerNodeID      string    `json:"peer_node_id"`
	PeerName        string    `json:"peer_name"`
	PeerIP          string    `json:"peer_ip"`
	PeerDNS         string    `json:"peer_dns,omitempty"`
	PeerURL         string    `json:"peer_url,omitempty"`
	State           string    `json:"state"`
	SASCode         string    `json:"sas_code,omitempty"`
	LocalConfirmed  bool      `json:"local_confirmed"`
	RemoteConfirmed bool      `json:"remote_confirmed"`
	ExposeProviders []string  `json:"expose_providers,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// TailscalePeerDiscoveryView combines Tailscale device state, CLIProxy probe info, and pairing state.
type TailscalePeerDiscoveryView struct {
	NodeID           string                    `json:"node_id"`
	HostName         string                    `json:"hostname"`
	DNSName          string                    `json:"dns_name"`
	DisplayName      string                    `json:"display_name"`
	IP               string                    `json:"ip"`
	TailscaleIPs     []string                  `json:"tailscale_ips"`
	OS               string                    `json:"os,omitempty"`
	Online           bool                      `json:"online"`
	CLIProxyDetected bool                      `json:"cliproxy_detected"`
	RemoteServerID   string                    `json:"remote_server_id,omitempty"`
	PeerURL          string                    `json:"peer_url"`
	AlreadyPaired    bool                      `json:"already_paired"`
	PairedOutboundID string                    `json:"paired_outbound_id,omitempty"`
	PairedInboundID  string                    `json:"paired_inbound_id,omitempty"`
	PairSession      *TailscalePairSessionView `json:"pair_session,omitempty"`
}

// TailscalePeersResponse is served by GET /v8/management/peers/tailscale.
type TailscalePeersResponse struct {
	Enabled       bool                         `json:"enabled"`
	BackendState  string                       `json:"backend_state,omitempty"`
	Error         string                       `json:"error,omitempty"`
	PeerPort      int                          `json:"peer_port"`
	Self          *TailscaleDevice             `json:"self,omitempty"`
	Peers         []TailscalePeerDiscoveryView `json:"peers"`
	ActiveSession []TailscalePairSessionView   `json:"sessions,omitempty"`
}

type tailscalePairSession struct {
	PeerNodeID      string
	PeerName        string
	PeerDNS         string
	PeerIP          string
	PeerURL         string
	LocalNodeID     string
	LocalPriv       *ecdh.PrivateKey
	LocalPub        []byte
	LocalNonce      []byte
	LocalClicked    bool
	LocalConfirmed  bool
	LocalToken      string
	ExposeProviders []string

	RemoteServerID  string
	RemoteName      string
	RemoteURL       string
	RemotePub       []byte
	RemoteNonce     []byte
	RemoteClicked   bool
	RemoteConfirmed bool
	RemoteToken     string

	SharedSecret []byte
	SASCode      string
	State        string
	LastError    string
	Finalized    bool
	ExpiresAt    time.Time
}

func (s *tailscalePairSession) view() TailscalePairSessionView {
	return TailscalePairSessionView{
		PeerNodeID:      s.PeerNodeID,
		PeerName:        s.PeerName,
		PeerIP:          s.PeerIP,
		PeerDNS:         s.PeerDNS,
		PeerURL:         s.PeerURL,
		State:           s.State,
		SASCode:         s.SASCode,
		LocalConfirmed:  s.LocalConfirmed,
		RemoteConfirmed: s.RemoteConfirmed,
		ExposeProviders: append([]string(nil), s.ExposeProviders...),
		LastError:       s.LastError,
		ExpiresAt:       s.ExpiresAt,
	}
}

// TailscalePairingOptions configures TailscalePairingManager.
type TailscalePairingOptions struct {
	Client          TailscaleClient
	HTTPClient      *http.Client
	ServerID        func() string
	LocalName       func() string
	Config          func() *config.Config
	DefaultExpose   func() []string
	OnPaired        func(ctx context.Context, res TailscalePairedResult) error
	Now             func() time.Time
	PeerURLOverride func(peerIP string, port int) string
}

// TailscalePairingManager manages Tailscale device discovery and mutual 6-digit SAS pairing.
type TailscalePairingManager struct {
	mu           sync.Mutex
	opts         TailscalePairingOptions
	sessions     map[string]*tailscalePairSession
	cachedSocket string
	cachedClient *LocalTailscaleClient
}

// NewTailscalePairingManager constructs a pairing manager.
func NewTailscalePairingManager(opts TailscalePairingOptions) *TailscalePairingManager {
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &TailscalePairingManager{
		opts:     opts,
		sessions: make(map[string]*tailscalePairSession),
	}
}

func (m *TailscalePairingManager) clientForConfig(cfg *config.Config) TailscaleClient {
	if m.opts.Client != nil {
		return m.opts.Client
	}
	if cfg == nil {
		return nil
	}
	socketPath := strings.TrimSpace(cfg.Peers.Tailscale.EffectiveSocket())
	m.mu.Lock()
	if m.cachedClient != nil && m.cachedSocket == socketPath {
		client := m.cachedClient
		m.mu.Unlock()
		return client
	}
	old := m.cachedClient
	created := NewLocalTailscaleClient(socketPath)
	m.cachedSocket = socketPath
	m.cachedClient = created
	m.mu.Unlock()
	old.Close()
	return created
}

// Close releases any cached Tailscale LocalAPI client connections.
func (m *TailscalePairingManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	client := m.cachedClient
	m.cachedClient = nil
	m.cachedSocket = ""
	m.mu.Unlock()
	client.Close()
}

func (m *TailscalePairingManager) peerPort(cfg *config.Config) int {
	if cfg == nil {
		return config.DefaultPeerListenPort
	}
	return cfg.Peers.Tailscale.EffectivePeerPort(cfg.Peers)
}

func (m *TailscalePairingManager) peerURLForIP(ip string, port int) string {
	if m.opts.PeerURLOverride != nil {
		if u := strings.TrimRight(strings.TrimSpace(m.opts.PeerURLOverride(ip, port)), "/"); u != "" {
			return u
		}
	}
	return "http://" + net.JoinHostPort(ip, strconv.Itoa(port))
}

func (m *TailscalePairingManager) localServerID() string {
	if m.opts.ServerID != nil {
		return strings.TrimSpace(m.opts.ServerID())
	}
	return ""
}

func (m *TailscalePairingManager) localDisplayName(self *TailscaleDevice) string {
	if self != nil && self.DisplayName() != "" {
		return self.DisplayName()
	}
	if m.opts.LocalName != nil {
		if name := strings.TrimSpace(m.opts.LocalName()); name != "" {
			return name
		}
	}
	return m.localServerID()
}

func (m *TailscalePairingManager) pruneExpiredLocked(now time.Time) {
	for id, s := range m.sessions {
		if !s.ExpiresAt.IsZero() && now.After(s.ExpiresAt) && s.State != PairStatePaired {
			delete(m.sessions, id)
		}
	}
}

func derivePairSASAndSecret(priv *ecdh.PrivateKey, localPub, remotePub, localNonce, remoteNonce []byte, localNodeID, remoteNodeID string) ([]byte, string, error) {
	peerKey, err := ecdh.X25519().NewPublicKey(remotePub)
	if err != nil {
		return nil, "", fmt.Errorf("invalid peer public key: %w", err)
	}
	shared, err := priv.ECDH(peerKey)
	if err != nil {
		return nil, "", fmt.Errorf("compute shared secret: %w", err)
	}
	pubs := [][]byte{localPub, remotePub}
	sort.Slice(pubs, func(i, j int) bool { return bytes.Compare(pubs[i], pubs[j]) < 0 })
	nonces := [][]byte{localNonce, remoteNonce}
	sort.Slice(nonces, func(i, j int) bool { return bytes.Compare(nonces[i], nonces[j]) < 0 })
	ids := []string{strings.TrimSpace(localNodeID), strings.TrimSpace(remoteNodeID)}
	sort.Strings(ids)

	h := sha256.New()
	h.Write([]byte("cpa-ts-pair-sas-v1\x00"))
	h.Write(shared)
	h.Write([]byte{0})
	h.Write(pubs[0])
	h.Write([]byte{0})
	h.Write(pubs[1])
	h.Write([]byte{0})
	h.Write(nonces[0])
	h.Write([]byte{0})
	h.Write(nonces[1])
	h.Write([]byte{0})
	h.Write([]byte(ids[0]))
	h.Write([]byte{0})
	h.Write([]byte(ids[1]))
	sum := h.Sum(nil)
	code := binary.BigEndian.Uint32(sum[:4]) % 1_000_000
	return shared, fmt.Sprintf("%06d", code), nil
}

func encryptPairPayload(shared []byte, sasCode string, payload encryptedPairSecretPayload) (string, string, error) {
	keyHash := sha256.New()
	keyHash.Write([]byte("cpa-ts-pair-aead-v1\x00"))
	keyHash.Write(shared)
	keyHash.Write([]byte{0})
	keyHash.Write([]byte(sasCode))
	key := keyHash.Sum(nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	iv := make([]byte, aead.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	ct := aead.Seal(nil, iv, raw, []byte(sasCode))
	return base64.StdEncoding.EncodeToString(ct), base64.StdEncoding.EncodeToString(iv), nil
}

func decryptPairPayload(shared []byte, sasCode, ciphertextB64, ivB64 string) (*encryptedPairSecretPayload, error) {
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ciphertextB64))
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	iv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ivB64))
	if err != nil {
		return nil, fmt.Errorf("decode iv: %w", err)
	}
	keyHash := sha256.New()
	keyHash.Write([]byte("cpa-ts-pair-aead-v1\x00"))
	keyHash.Write(shared)
	keyHash.Write([]byte{0})
	keyHash.Write([]byte(sasCode))
	key := keyHash.Sum(nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(iv) != aead.NonceSize() {
		return nil, errors.New("invalid iv length")
	}
	plain, err := aead.Open(nil, iv, ct, []byte(sasCode))
	if err != nil {
		return nil, fmt.Errorf("decrypt pair payload: %w", err)
	}
	var out encryptedPairSecretPayload
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("decode pair payload: %w", err)
	}
	if strings.TrimSpace(out.InboundToken) == "" {
		return nil, errors.New("empty inbound token in pair payload")
	}
	return &out, nil
}

func canonicalTailscaleNodeKey(dev *TailscaleDevice) string {
	if dev == nil {
		return ""
	}
	if id := strings.TrimSpace(dev.NodeID); id != "" {
		return id
	}
	if ip := dev.PrimaryIP(); ip != "" {
		return ip
	}
	return strings.TrimSpace(dev.DNSName)
}

func sanitizePeerID(name, nodeID string) string {
	base := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' || r == ' ' {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-_")
	if cleaned == "" {
		cleaned = "ts-" + strings.ToLower(strings.TrimSpace(nodeID))
	}
	if len(cleaned) > 40 {
		cleaned = cleaned[:40]
	}
	return "ts-" + cleaned
}

func findExistingPeerLinks(cfg *config.Config, peerIP, peerDNS string, port int) (outboundID, inboundID string) {
	if cfg == nil {
		return "", ""
	}
	wantHostPort := net.JoinHostPort(peerIP, strconv.Itoa(port))
	wantDNS := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(peerDNS), "."))
	for _, out := range cfg.Peers.Outbound {
		u := strings.ToLower(strings.TrimSpace(out.URL))
		if (peerIP != "" && (strings.Contains(u, "://"+wantHostPort) || strings.Contains(u, "://"+strings.ToLower(peerIP)+":"))) ||
			(wantDNS != "" && strings.Contains(u, "://"+wantDNS)) {
			outboundID = out.ID
			break
		}
	}
	if outboundID != "" {
		for _, in := range cfg.Peers.Inbound {
			if in.ID == outboundID {
				inboundID = in.ID
				break
			}
		}
	}
	return outboundID, inboundID
}

// LocalInfo returns this node's pairing capability info for GET /peer/v1/pair/info.
func (m *TailscalePairingManager) LocalInfo(ctx context.Context) (*TailscalePairInfo, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return nil, errors.New("tailscale pairing disabled")
	}
	tsClient := m.clientForConfig(cfg)
	var self *TailscaleDevice
	if tsClient != nil {
		if st, err := tsClient.Status(ctx); err == nil && st != nil {
			self = st.Self
		}
	}
	return &TailscalePairInfo{
		ProtocolVersion:  ProtocolVersion,
		ServerID:         m.localServerID(),
		Name:             m.localDisplayName(self),
		NodeID:           canonicalTailscaleNodeKey(self),
		PeerPort:         m.peerPort(cfg),
		PairingSupported: true,
	}, nil
}

// VerifyTailscaleCaller verifies an incoming peer HTTP request via tailscaled WhoIs.
func (m *TailscalePairingManager) VerifyTailscaleCaller(ctx context.Context, remoteAddr string) (*TailscaleDevice, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return nil, errors.New("tailscale pairing disabled")
	}
	tsClient := m.clientForConfig(cfg)
	if tsClient == nil {
		return nil, errors.New("tailscale client unavailable")
	}
	dev, err := tsClient.WhoIs(ctx, remoteAddr)
	if err != nil {
		return nil, err
	}
	if dev == nil || canonicalTailscaleNodeKey(dev) == "" {
		return nil, errors.New("unknown tailscale caller")
	}
	return dev, nil
}

// Discover lists all Tailscale devices, probes online devices for CLIProxyAPI peer service,
// and attaches active pairing sessions.
func (m *TailscalePairingManager) Discover(ctx context.Context) TailscalePeersResponse {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return TailscalePeersResponse{Enabled: false, Peers: []TailscalePeerDiscoveryView{}}
	}
	port := m.peerPort(cfg)
	tsClient := m.clientForConfig(cfg)
	st, err := tsClient.Status(ctx)
	if err != nil {
		return TailscalePeersResponse{
			Enabled:  true,
			PeerPort: port,
			Error:    err.Error(),
			Peers:    []TailscalePeerDiscoveryView{},
		}
	}

	m.mu.Lock()
	m.pruneExpiredLocked(m.opts.Now())
	sessionSnapshots := make(map[string]TailscalePairSessionView, len(m.sessions))
	activeSessions := make([]TailscalePairSessionView, 0, len(m.sessions))
	for id, s := range m.sessions {
		v := s.view()
		sessionSnapshots[id] = v
		activeSessions = append(activeSessions, v)
	}
	m.mu.Unlock()

	views := make([]TailscalePeerDiscoveryView, len(st.Peers))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i, dev := range st.Peers {
		nodeKey := canonicalTailscaleNodeKey(&dev)
		ip := dev.PrimaryIP()
		peerURL := ""
		if ip != "" {
			peerURL = m.peerURLForIP(ip, port)
		}
		outID, inID := findExistingPeerLinks(cfg, ip, dev.DNSName, port)
		view := TailscalePeerDiscoveryView{
			NodeID:           nodeKey,
			HostName:         dev.HostName,
			DNSName:          dev.DNSName,
			DisplayName:      dev.DisplayName(),
			IP:               ip,
			TailscaleIPs:     dev.TailscaleIPs,
			OS:               dev.OS,
			Online:           dev.Online,
			PeerURL:          peerURL,
			AlreadyPaired:    outID != "" && inID != "",
			PairedOutboundID: outID,
			PairedInboundID:  inID,
		}
		if s, ok := sessionSnapshots[nodeKey]; ok {
			sv := s
			view.PairSession = &sv
		}
		views[i] = view

		if dev.Online && peerURL != "" {
			idx := i
			targetURL := peerURL
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				case <-ctx.Done():
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				info, errProbe := m.probePeerInfo(probeCtx, targetURL)
				if errProbe == nil && info != nil && info.PairingSupported {
					views[idx].CLIProxyDetected = true
					views[idx].RemoteServerID = info.ServerID
				}
			}()
		}
	}
	wg.Wait()

	sort.Slice(activeSessions, func(i, j int) bool {
		return activeSessions[i].PeerNodeID < activeSessions[j].PeerNodeID
	})

	return TailscalePeersResponse{
		Enabled:       true,
		BackendState:  st.BackendState,
		PeerPort:      port,
		Self:          st.Self,
		Peers:         views,
		ActiveSession: activeSessions,
	}
}

func (m *TailscalePairingManager) probePeerInfo(ctx context.Context, peerURL string) (*TailscalePairInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(peerURL, "/")+"/peer/v1/pair/info", nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("probe status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	var info TailscalePairInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// StartPairing is called by the local management API when the operator clicks
// "Enable direct peering" for a Tailscale device.
func (m *TailscalePairingManager) StartPairing(ctx context.Context, peerNodeID string, exposeProviders []string) (TailscalePairSessionView, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return TailscalePairSessionView{}, errors.New("tailscale pairing is not enabled")
	}
	tsClient := m.clientForConfig(cfg)
	st, err := tsClient.Status(ctx)
	if err != nil {
		return TailscalePairSessionView{}, fmt.Errorf("read tailscale status: %w", err)
	}
	if st.Self == nil || st.Self.PrimaryIP() == "" {
		return TailscalePairSessionView{}, errors.New("local tailscale node is not connected")
	}
	peerNodeID = strings.TrimSpace(peerNodeID)
	var target *TailscaleDevice
	for i := range st.Peers {
		dev := st.Peers[i]
		if canonicalTailscaleNodeKey(&dev) == peerNodeID || dev.PrimaryIP() == peerNodeID || strings.EqualFold(dev.DNSName, peerNodeID) {
			target = &dev
			break
		}
	}
	if target == nil {
		return TailscalePairSessionView{}, fmt.Errorf("tailscale peer %q not found", peerNodeID)
	}
	peerIP := target.PrimaryIP()
	if peerIP == "" {
		return TailscalePairSessionView{}, fmt.Errorf("tailscale peer %q has no IP address", target.DisplayName())
	}
	port := m.peerPort(cfg)
	nodeKey := canonicalTailscaleNodeKey(target)
	localNodeKey := canonicalTailscaleNodeKey(st.Self)
	localURL := m.peerURLForIP(st.Self.PrimaryIP(), port)
	peerURL := m.peerURLForIP(peerIP, port)

	if len(exposeProviders) == 0 {
		if len(cfg.Peers.Tailscale.DefaultExposeProviders) > 0 {
			exposeProviders = append([]string(nil), cfg.Peers.Tailscale.DefaultExposeProviders...)
		} else if m.opts.DefaultExpose != nil {
			exposeProviders = m.opts.DefaultExpose()
		}
	}

	now := m.opts.Now()
	m.mu.Lock()
	m.pruneExpiredLocked(now)
	sess, exists := m.sessions[nodeKey]
	if !exists || sess.State == PairStateCancelled || sess.State == PairStateFailed || sess.State == PairStatePaired {
		sess = &tailscalePairSession{
			PeerNodeID:  nodeKey,
			PeerName:    target.DisplayName(),
			PeerDNS:     target.DNSName,
			PeerIP:      peerIP,
			PeerURL:     peerURL,
			LocalNodeID: localNodeKey,
			State:       PairStateWaitingForPeer,
			ExpiresAt:   now.Add(TailscalePairSessionTTL),
		}
		m.sessions[nodeKey] = sess
	}
	if sess.LocalPriv == nil {
		priv, errKey := ecdh.X25519().GenerateKey(rand.Reader)
		if errKey != nil {
			m.mu.Unlock()
			return TailscalePairSessionView{}, fmt.Errorf("generate ephemeral pairing key: %w", errKey)
		}
		nonce := make([]byte, 16)
		if _, errRand := rand.Read(nonce); errRand != nil {
			m.mu.Unlock()
			return TailscalePairSessionView{}, fmt.Errorf("generate pairing nonce: %w", errRand)
		}
		sess.LocalPriv = priv
		sess.LocalPub = priv.PublicKey().Bytes()
		sess.LocalNonce = nonce
	}
	sess.LocalClicked = true
	sess.LocalNodeID = localNodeKey
	sess.PeerName = target.DisplayName()
	sess.PeerDNS = target.DNSName
	sess.PeerIP = peerIP
	sess.PeerURL = peerURL
	sess.ExposeProviders = append([]string(nil), exposeProviders...)
	sess.LastError = ""
	sess.ExpiresAt = now.Add(TailscalePairSessionTTL)

	if sess.RemoteClicked && len(sess.RemotePub) > 0 && len(sess.RemoteNonce) > 0 && sess.SASCode == "" {
		shared, sas, errSAS := derivePairSASAndSecret(sess.LocalPriv, sess.LocalPub, sess.RemotePub, sess.LocalNonce, sess.RemoteNonce, localNodeKey, nodeKey)
		if errSAS != nil {
			sess.State = PairStateFailed
			sess.LastError = errSAS.Error()
			v := sess.view()
			m.mu.Unlock()
			return v, errSAS
		}
		sess.SharedSecret = shared
		sess.SASCode = sas
		sess.State = PairStateVerifyCode
	} else if !sess.RemoteClicked {
		sess.State = PairStateWaitingForPeer
	}

	proposeReq := TailscalePairProposeRequest{
		ServerID: m.localServerID(),
		Name:     m.localDisplayName(st.Self),
		PeerURL:  localURL,
		PubKey:   base64.StdEncoding.EncodeToString(sess.LocalPub),
		Nonce:    base64.StdEncoding.EncodeToString(sess.LocalNonce),
	}
	m.mu.Unlock()

	// Send proposal to the remote Tailscale device's peer listener.
	proposeResp, errSend := m.sendPropose(ctx, peerURL, proposeReq)
	m.mu.Lock()
	defer m.mu.Unlock()
	sess = m.sessions[nodeKey]
	if sess == nil {
		return TailscalePairSessionView{}, errors.New("pairing session cancelled")
	}
	if errSend != nil {
		sess.LastError = errSend.Error()
		// Keep waiting_for_peer if the peer isn't reachable yet, unless it failed during verify_code.
		return sess.view(), errSend
	}
	if proposeResp != nil && proposeResp.PubKey != "" && proposeResp.Nonce != "" {
		remotePub, errPub := base64.StdEncoding.DecodeString(proposeResp.PubKey)
		remoteNonce, errNonce := base64.StdEncoding.DecodeString(proposeResp.Nonce)
		if errPub == nil && errNonce == nil && len(remotePub) > 0 && len(remoteNonce) > 0 {
			sess.RemoteClicked = true
			sess.RemotePub = remotePub
			sess.RemoteNonce = remoteNonce
			sess.RemoteServerID = strings.TrimSpace(proposeResp.ServerID)
			if name := strings.TrimSpace(proposeResp.Name); name != "" {
				sess.RemoteName = name
			}
			if u := strings.TrimRight(strings.TrimSpace(proposeResp.PeerURL), "/"); u != "" {
				sess.RemoteURL = u
			}
			if sess.SASCode == "" {
				shared, sas, errSAS := derivePairSASAndSecret(sess.LocalPriv, sess.LocalPub, sess.RemotePub, sess.LocalNonce, sess.RemoteNonce, localNodeKey, nodeKey)
				if errSAS != nil {
					sess.State = PairStateFailed
					sess.LastError = errSAS.Error()
					return sess.view(), errSAS
				}
				sess.SharedSecret = shared
				sess.SASCode = sas
				sess.State = PairStateVerifyCode
			}
		}
	}
	return sess.view(), nil
}

// HandlePeerPropose handles POST /peer/v1/pair/propose from a verified Tailscale peer.
func (m *TailscalePairingManager) HandlePeerPropose(ctx context.Context, caller *TailscaleDevice, req TailscalePairProposeRequest) (TailscalePairProposeResponse, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return TailscalePairProposeResponse{}, errors.New("tailscale pairing disabled")
	}
	remotePub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PubKey))
	if err != nil || len(remotePub) == 0 {
		return TailscalePairProposeResponse{}, errors.New("invalid pub_key")
	}
	remoteNonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Nonce))
	if err != nil || len(remoteNonce) < 8 {
		return TailscalePairProposeResponse{}, errors.New("invalid nonce")
	}
	tsClient := m.clientForConfig(cfg)
	st, err := tsClient.Status(ctx)
	if err != nil || st.Self == nil {
		return TailscalePairProposeResponse{}, errors.New("local tailscale node unavailable")
	}
	port := m.peerPort(cfg)
	nodeKey := canonicalTailscaleNodeKey(caller)
	localNodeKey := canonicalTailscaleNodeKey(st.Self)
	callerIP := caller.PrimaryIP()
	peerURL := strings.TrimRight(strings.TrimSpace(req.PeerURL), "/")
	if peerURL == "" && callerIP != "" {
		peerURL = m.peerURLForIP(callerIP, port)
	}
	localURL := m.peerURLForIP(st.Self.PrimaryIP(), port)

	now := m.opts.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(now)

	sess, exists := m.sessions[nodeKey]
	if !exists || sess.State == PairStateCancelled || sess.State == PairStateFailed || sess.State == PairStatePaired {
		sess = &tailscalePairSession{
			PeerNodeID:  nodeKey,
			PeerName:    caller.DisplayName(),
			PeerDNS:     caller.DNSName,
			PeerIP:      callerIP,
			PeerURL:     peerURL,
			LocalNodeID: localNodeKey,
			State:       PairStateIncomingRequest,
			ExpiresAt:   now.Add(TailscalePairSessionTTL),
		}
		m.sessions[nodeKey] = sess
	}
	sess.RemoteClicked = true
	sess.RemotePub = remotePub
	sess.RemoteNonce = remoteNonce
	sess.RemoteServerID = strings.TrimSpace(req.ServerID)
	sess.RemoteName = strings.TrimSpace(req.Name)
	sess.RemoteURL = peerURL
	if sess.PeerIP == "" {
		sess.PeerIP = callerIP
	}
	if sess.PeerURL == "" {
		sess.PeerURL = peerURL
	}
	sess.ExpiresAt = now.Add(TailscalePairSessionTTL)

	resp := TailscalePairProposeResponse{
		Status:   PairStateWaitingForPeer,
		ServerID: m.localServerID(),
		Name:     m.localDisplayName(st.Self),
		PeerURL:  localURL,
	}
	if sess.LocalClicked && sess.LocalPriv != nil {
		shared, sas, errSAS := derivePairSASAndSecret(sess.LocalPriv, sess.LocalPub, sess.RemotePub, sess.LocalNonce, sess.RemoteNonce, localNodeKey, nodeKey)
		if errSAS != nil {
			sess.State = PairStateFailed
			sess.LastError = errSAS.Error()
			return TailscalePairProposeResponse{}, errSAS
		}
		sess.SharedSecret = shared
		sess.SASCode = sas
		if !sess.LocalConfirmed {
			sess.State = PairStateVerifyCode
		}
		resp.Status = PairStateVerifyCode
		resp.PubKey = base64.StdEncoding.EncodeToString(sess.LocalPub)
		resp.Nonce = base64.StdEncoding.EncodeToString(sess.LocalNonce)
	} else {
		sess.State = PairStateIncomingRequest
	}
	return resp, nil
}

// ConfirmPairing is called by the local management API when the operator confirms
// that the 6-digit SAS code matches the other device.
func (m *TailscalePairingManager) ConfirmPairing(ctx context.Context, peerNodeID string) (TailscalePairSessionView, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return TailscalePairSessionView{}, errors.New("tailscale pairing is not enabled")
	}
	tsClient := m.clientForConfig(cfg)
	st, err := tsClient.Status(ctx)
	if err != nil || st.Self == nil {
		return TailscalePairSessionView{}, errors.New("local tailscale node unavailable")
	}
	port := m.peerPort(cfg)
	localURL := m.peerURLForIP(st.Self.PrimaryIP(), port)
	peerNodeID = strings.TrimSpace(peerNodeID)

	m.mu.Lock()
	m.pruneExpiredLocked(m.opts.Now())
	sess := m.sessions[peerNodeID]
	if sess == nil {
		m.mu.Unlock()
		return TailscalePairSessionView{}, fmt.Errorf("no active pairing session for %q", peerNodeID)
	}
	if sess.SASCode == "" || len(sess.SharedSecret) == 0 {
		m.mu.Unlock()
		return sess.view(), errors.New("pairing verification code is not ready yet")
	}
	if sess.LocalToken == "" {
		tok, errTok := GeneratePeerToken()
		if errTok != nil {
			m.mu.Unlock()
			return sess.view(), errTok
		}
		sess.LocalToken = tok
	}
	sess.LocalConfirmed = true
	if !sess.RemoteConfirmed {
		sess.State = PairStateWaitingForConfirm
	}
	ct, iv, errEnc := encryptPairPayload(sess.SharedSecret, sess.SASCode, encryptedPairSecretPayload{
		InboundToken: sess.LocalToken,
		PeerURL:      localURL,
		ServerID:     m.localServerID(),
		Name:         m.localDisplayName(st.Self),
	})
	if errEnc != nil {
		m.mu.Unlock()
		return sess.view(), fmt.Errorf("encrypt pairing secret: %w", errEnc)
	}
	targetURL := sess.PeerURL
	confirmReq := TailscalePairConfirmRequest{
		SASCode:    sess.SASCode,
		Ciphertext: ct,
		IV:         iv,
	}
	m.mu.Unlock()

	confirmResp, errSend := m.sendConfirm(ctx, targetURL, confirmReq)
	if errSend != nil {
		m.mu.Lock()
		if s := m.sessions[peerNodeID]; s != nil {
			s.LastError = errSend.Error()
		}
		v := TailscalePairSessionView{}
		if s := m.sessions[peerNodeID]; s != nil {
			v = s.view()
		}
		m.mu.Unlock()
		return v, errSend
	}

	var finalizeRes *TailscalePairedResult
	m.mu.Lock()
	sess = m.sessions[peerNodeID]
	if sess == nil {
		m.mu.Unlock()
		return TailscalePairSessionView{}, errors.New("pairing session removed")
	}
	if confirmResp != nil && confirmResp.Ciphertext != "" && confirmResp.IV != "" {
		dec, errDec := decryptPairPayload(sess.SharedSecret, sess.SASCode, confirmResp.Ciphertext, confirmResp.IV)
		if errDec != nil {
			sess.State = PairStateFailed
			sess.LastError = errDec.Error()
			v := sess.view()
			m.mu.Unlock()
			return v, errDec
		}
		sess.RemoteConfirmed = true
		sess.RemoteToken = dec.InboundToken
		if dec.PeerURL != "" {
			sess.RemoteURL = strings.TrimRight(strings.TrimSpace(dec.PeerURL), "/")
		}
		if dec.ServerID != "" {
			sess.RemoteServerID = dec.ServerID
		}
		if dec.Name != "" {
			sess.RemoteName = dec.Name
		}
	}
	if sess.LocalConfirmed && sess.RemoteConfirmed && !sess.Finalized {
		sess.Finalized = true
		sess.State = PairStatePaired
		finalizeRes = m.buildPairedResultLocked(sess)
	}
	v := sess.view()
	m.mu.Unlock()

	if finalizeRes != nil && m.opts.OnPaired != nil {
		if errPair := m.opts.OnPaired(ctx, *finalizeRes); errPair != nil {
			m.mu.Lock()
			if s := m.sessions[peerNodeID]; s != nil {
				s.Finalized = false
				s.State = PairStateFailed
				s.LastError = errPair.Error()
				v = s.view()
			}
			m.mu.Unlock()
			return v, errPair
		}
	}
	return v, nil
}

// HandlePeerConfirm handles POST /peer/v1/pair/confirm from a verified Tailscale peer.
func (m *TailscalePairingManager) HandlePeerConfirm(ctx context.Context, caller *TailscaleDevice, req TailscalePairConfirmRequest) (TailscalePairConfirmResponse, error) {
	cfg := m.opts.Config()
	if cfg == nil || !cfg.Peers.Tailscale.Enabled {
		return TailscalePairConfirmResponse{}, errors.New("tailscale pairing disabled")
	}
	nodeKey := canonicalTailscaleNodeKey(caller)
	tsClient := m.clientForConfig(cfg)
	st, err := tsClient.Status(ctx)
	if err != nil || st.Self == nil {
		return TailscalePairConfirmResponse{}, errors.New("local tailscale node unavailable")
	}
	port := m.peerPort(cfg)
	localURL := m.peerURLForIP(st.Self.PrimaryIP(), port)

	var finalizeRes *TailscalePairedResult
	var resp TailscalePairConfirmResponse

	m.mu.Lock()
	m.pruneExpiredLocked(m.opts.Now())
	sess := m.sessions[nodeKey]
	if sess == nil || sess.SASCode == "" || len(sess.SharedSecret) == 0 {
		m.mu.Unlock()
		return TailscalePairConfirmResponse{}, errors.New("no active verifiable pairing session")
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.SASCode)), []byte(sess.SASCode)) != 1 {
		m.mu.Unlock()
		return TailscalePairConfirmResponse{}, errors.New("SAS verification code mismatch")
	}
	dec, errDec := decryptPairPayload(sess.SharedSecret, sess.SASCode, req.Ciphertext, req.IV)
	if errDec != nil {
		m.mu.Unlock()
		return TailscalePairConfirmResponse{}, errDec
	}
	sess.RemoteConfirmed = true
	sess.RemoteToken = dec.InboundToken
	if dec.PeerURL != "" {
		sess.RemoteURL = strings.TrimRight(strings.TrimSpace(dec.PeerURL), "/")
	}
	if dec.ServerID != "" {
		sess.RemoteServerID = dec.ServerID
	}
	if dec.Name != "" {
		sess.RemoteName = dec.Name
	}

	if sess.LocalConfirmed {
		if sess.LocalToken == "" {
			tok, errTok := GeneratePeerToken()
			if errTok != nil {
				m.mu.Unlock()
				return TailscalePairConfirmResponse{}, errTok
			}
			sess.LocalToken = tok
		}
		ct, iv, errEnc := encryptPairPayload(sess.SharedSecret, sess.SASCode, encryptedPairSecretPayload{
			InboundToken: sess.LocalToken,
			PeerURL:      localURL,
			ServerID:     m.localServerID(),
			Name:         m.localDisplayName(st.Self),
		})
		if errEnc != nil {
			m.mu.Unlock()
			return TailscalePairConfirmResponse{}, errEnc
		}
		resp = TailscalePairConfirmResponse{
			Status:     PairStatePaired,
			SASCode:    sess.SASCode,
			Ciphertext: ct,
			IV:         iv,
		}
		if !sess.Finalized {
			sess.Finalized = true
			sess.State = PairStatePaired
			finalizeRes = m.buildPairedResultLocked(sess)
		}
	} else {
		resp = TailscalePairConfirmResponse{
			Status:  PairStateWaitingForConfirm,
			SASCode: sess.SASCode,
		}
	}
	m.mu.Unlock()

	if finalizeRes != nil && m.opts.OnPaired != nil {
		if errPair := m.opts.OnPaired(ctx, *finalizeRes); errPair != nil {
			m.mu.Lock()
			if s := m.sessions[nodeKey]; s != nil {
				s.Finalized = false
				s.State = PairStateFailed
				s.LastError = errPair.Error()
			}
			m.mu.Unlock()
			return TailscalePairConfirmResponse{}, errPair
		}
	}
	return resp, nil
}

// CancelPairing cancels a local pairing session and notifies the remote peer best-effort.
func (m *TailscalePairingManager) CancelPairing(ctx context.Context, peerNodeID string) error {
	peerNodeID = strings.TrimSpace(peerNodeID)
	m.mu.Lock()
	sess := m.sessions[peerNodeID]
	targetURL := ""
	if sess != nil {
		targetURL = sess.PeerURL
		delete(m.sessions, peerNodeID)
	}
	m.mu.Unlock()

	if targetURL != "" {
		cancelCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cancelCtx, http.MethodPost, strings.TrimRight(targetURL, "/")+"/peer/v1/pair/cancel", bytes.NewReader([]byte(`{}`)))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, errDo := m.opts.HTTPClient.Do(req); errDo == nil {
				_ = resp.Body.Close()
			}
		}
	}
	return nil
}

// HandlePeerCancel handles POST /peer/v1/pair/cancel from a verified Tailscale peer.
func (m *TailscalePairingManager) HandlePeerCancel(caller *TailscaleDevice) {
	nodeKey := canonicalTailscaleNodeKey(caller)
	if nodeKey == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, nodeKey)
	m.mu.Unlock()
}

func (m *TailscalePairingManager) buildPairedResultLocked(s *tailscalePairSession) *TailscalePairedResult {
	name := s.PeerName
	if s.RemoteName != "" {
		name = s.RemoteName
	}
	peerURL := s.PeerURL
	if s.RemoteURL != "" {
		peerURL = s.RemoteURL
	}
	return &TailscalePairedResult{
		PeerID:          sanitizePeerID(name, s.PeerNodeID),
		PeerName:        name,
		PeerNodeID:      s.PeerNodeID,
		PeerServerID:    s.RemoteServerID,
		PeerURL:         peerURL,
		InboundToken:    s.LocalToken,
		OutboundToken:   s.RemoteToken,
		ExposeProviders: append([]string(nil), s.ExposeProviders...),
	}
}

func (m *TailscalePairingManager) sendPropose(ctx context.Context, peerURL string, payload TailscalePairProposeRequest) (*TailscalePairProposeResponse, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerURL, "/")+"/peer/v1/pair/propose", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach peer %s: %w", peerURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("peer propose returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out TailscalePairProposeResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode peer propose response: %w", err)
	}
	return &out, nil
}

func (m *TailscalePairingManager) sendConfirm(ctx context.Context, peerURL string, payload TailscalePairConfirmRequest) (*TailscalePairConfirmResponse, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerURL, "/")+"/peer/v1/pair/confirm", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach peer %s: %w", peerURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("peer confirm returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out TailscalePairConfirmResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode peer confirm response: %w", err)
	}
	return &out, nil
}
