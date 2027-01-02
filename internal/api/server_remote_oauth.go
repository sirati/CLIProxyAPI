package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	managementHandlers "github.com/router-for-me/CLIProxyAPI/v8/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	log "github.com/sirupsen/logrus"
)

const (
	remoteOAuthReconcileInterval     = 10 * time.Second
	remoteOAuthRetryBindInterval     = 500 * time.Millisecond
	remoteOAuthTailscaleQueryTimeout = 5 * time.Second
	remoteOAuthCertEnsureTimeout     = 45 * time.Second
)

type remoteOAuthListenerManager struct {
	mu                  sync.Mutex
	addr                string
	listener            net.Listener
	server              *http.Server
	stopCh              chan struct{}
	stopped             bool
	started             bool
	status              managementHandlers.RemoteOAuthRuntimeStatus
	funnelClientFactory func(socketPath string) peer.TailscaleFunnelClient
	cachedFunnelSocket  string
	cachedFunnelClient  peer.TailscaleFunnelClient
	stopCtx             context.Context
	stopCancel          context.CancelFunc
	lastLogSignature    string
	certVerifiedDomain  string
	certAttemptedAt     time.Time
	certEnsuring        bool
	certError           string

	// Tracks the Funnel entry managed by this process so disabling or changing
	// ports cleans up only our own proxy route.
	managedFunnelSocket   string
	managedFunnelPort     int
	managedFunnelHostPort string
	managedFunnelProxy    string
}

func newRemoteOAuthListenerManager() *remoteOAuthListenerManager {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &remoteOAuthListenerManager{
		stopCh:     make(chan struct{}),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		funnelClientFactory: func(socketPath string) peer.TailscaleFunnelClient {
			return peer.NewLocalTailscaleClient(socketPath)
		},
	}
}

func closeTailscaleFunnelClient(client peer.TailscaleFunnelClient) {
	if client == nil {
		return
	}
	if closer, ok := client.(interface{ Close() }); ok && closer != nil {
		closer.Close()
	}
}

func (m *remoteOAuthListenerManager) funnelClientForSocket(socketPath string) peer.TailscaleFunnelClient {
	socketPath = strings.TrimSpace(socketPath)
	m.mu.Lock()
	if m.stopped || m.funnelClientFactory == nil {
		m.mu.Unlock()
		return nil
	}
	if m.cachedFunnelClient != nil && m.cachedFunnelSocket == socketPath {
		client := m.cachedFunnelClient
		m.mu.Unlock()
		return client
	}
	factory := m.funnelClientFactory
	m.mu.Unlock()

	created := factory(socketPath)

	m.mu.Lock()
	if m.stopped || m.funnelClientFactory == nil {
		m.mu.Unlock()
		closeTailscaleFunnelClient(created)
		return nil
	}
	if m.cachedFunnelClient != nil && m.cachedFunnelSocket == socketPath {
		winner := m.cachedFunnelClient
		m.mu.Unlock()
		closeTailscaleFunnelClient(created)
		return winner
	}
	oldClient := m.cachedFunnelClient
	m.cachedFunnelSocket = socketPath
	m.cachedFunnelClient = created
	m.mu.Unlock()

	closeTailscaleFunnelClient(oldClient)
	return created
}

// SetRemoteOAuthFunnelClientFactory overrides the Tailscale Funnel LocalAPI
// client constructor (used by unit tests).
func (s *Server) SetRemoteOAuthFunnelClientFactory(fn func(socketPath string) peer.TailscaleFunnelClient) {
	if s == nil || s.remoteOAuthListener == nil || fn == nil {
		return
	}
	s.remoteOAuthListener.mu.Lock()
	s.remoteOAuthListener.funnelClientFactory = fn
	oldClient := s.remoteOAuthListener.cachedFunnelClient
	s.remoteOAuthListener.cachedFunnelClient = nil
	s.remoteOAuthListener.cachedFunnelSocket = ""
	s.remoteOAuthListener.mu.Unlock()
	closeTailscaleFunnelClient(oldClient)
}

// RemoteOAuthRuntimeStatus returns the latest isolated listener and Tailscale Funnel status.
func (s *Server) RemoteOAuthRuntimeStatus() managementHandlers.RemoteOAuthRuntimeStatus {
	if s == nil || s.remoteOAuthListener == nil {
		return managementHandlers.RemoteOAuthRuntimeStatus{}
	}
	s.remoteOAuthListener.mu.Lock()
	status := s.remoteOAuthListener.status
	s.remoteOAuthListener.mu.Unlock()
	if status.Listen == "" {
		if cfg := s.getConfig(); cfg != nil {
			status.Enabled = cfg.RemoteOAuth.Enabled
			status.Listen = cfg.RemoteOAuth.EffectiveListen()
			status.TailscaleFunnel = cfg.RemoteOAuth.TailscaleFunnel
			status.TailscaleFunnelPort = cfg.RemoteOAuth.EffectiveTailscaleFunnelPort()
			if status.PublicBaseURL == "" {
				status.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.RemoteOAuth.PublicBaseURL), "/")
			}
		}
	}
	return status
}

// RemoteOAuthPublicHandler exposes the isolated remote OAuth public handler (for tests and wiring).
func (s *Server) RemoteOAuthPublicHandler() http.Handler {
	if s == nil || s.mgmt == nil {
		return http.NotFoundHandler()
	}
	return s.mgmt.RemoteOAuthPublicHandler()
}

func (s *Server) startRemoteOAuthListener() {
	if s == nil || s.remoteOAuthListener == nil {
		return
	}
	m := s.remoteOAuthListener
	m.mu.Lock()
	if m.stopped || m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	stopCh := m.stopCh
	m.mu.Unlock()

	s.reconcileRemoteOAuthListener()

	go func() {
		for {
			delay := remoteOAuthReconcileInterval
			cfg := s.getConfig()
			m.mu.Lock()
			needsFastBind := cfg != nil && cfg.RemoteOAuth.Enabled && m.listener == nil
			m.mu.Unlock()
			if needsFastBind {
				delay = remoteOAuthRetryBindInterval
			}
			timer := time.NewTimer(delay)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
				s.reconcileRemoteOAuthListener()
			}
		}
	}()
}

// ReconcileRemoteOAuthListenerNow runs one immediate reconciliation pass (useful for tests).
func (s *Server) ReconcileRemoteOAuthListenerNow() {
	s.reconcileRemoteOAuthListener()
}

func (s *Server) reconcileRemoteOAuthListener() {
	if s == nil || s.remoteOAuthListener == nil || s.mgmt == nil {
		return
	}
	cfg := s.getConfig()
	m := s.remoteOAuthListener

	if cfg == nil || !cfg.RemoteOAuth.Enabled {
		var oldSrv *http.Server
		var oldLn net.Listener
		var oldSocket, oldHostPort, oldProxy string
		var oldPort int
		var factory func(string) peer.TailscaleFunnelClient
		var cachedClient peer.TailscaleFunnelClient
		var cachedSocket string

		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return
		}
		oldSrv, oldLn = m.server, m.listener
		m.server, m.listener, m.addr = nil, nil, ""
		oldSocket, oldPort, oldHostPort, oldProxy = m.managedFunnelSocket, m.managedFunnelPort, m.managedFunnelHostPort, m.managedFunnelProxy
		m.managedFunnelSocket, m.managedFunnelPort, m.managedFunnelHostPort, m.managedFunnelProxy = "", 0, "", ""
		cachedClient, cachedSocket = m.cachedFunnelClient, m.cachedFunnelSocket
		m.cachedFunnelClient, m.cachedFunnelSocket = nil, ""
		factory = m.funnelClientFactory
		listenDefault := config.DefaultRemoteOAuthListen
		funnelEnabled := false
		funnelPort := config.DefaultRemoteOAuthTailscaleFunnelPort
		if cfg != nil {
			listenDefault = cfg.RemoteOAuth.EffectiveListen()
			funnelEnabled = cfg.RemoteOAuth.TailscaleFunnel
			funnelPort = cfg.RemoteOAuth.EffectiveTailscaleFunnelPort()
		}
		m.status = managementHandlers.RemoteOAuthRuntimeStatus{
			Enabled:             false,
			Listen:              listenDefault,
			TailscaleFunnel:     funnelEnabled,
			TailscaleFunnelPort: funnelPort,
		}
		m.mu.Unlock()

		if oldSrv != nil {
			_ = oldSrv.Close()
		}
		if oldLn != nil {
			_ = oldLn.Close()
		}
		if oldHostPort != "" && oldProxy != "" {
			if cachedClient != nil && cachedSocket == strings.TrimSpace(oldSocket) {
				cleanupManagedTailscaleFunnel(cachedClient, oldPort, oldHostPort, oldProxy)
				closeTailscaleFunnelClient(cachedClient)
			} else {
				closeTailscaleFunnelClient(cachedClient)
				if factory != nil {
					tmp := factory(oldSocket)
					cleanupManagedTailscaleFunnel(tmp, oldPort, oldHostPort, oldProxy)
					closeTailscaleFunnelClient(tmp)
				}
			}
		} else {
			closeTailscaleFunnelClient(cachedClient)
		}
		return
	}

	desiredAddr := cfg.RemoteOAuth.EffectiveListen()

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	needRestart := m.listener == nil || m.addr != desiredAddr
	var toCloseSrv *http.Server
	var toCloseLn net.Listener
	if needRestart && m.listener != nil {
		toCloseSrv, toCloseLn = m.server, m.listener
		m.server, m.listener, m.addr = nil, nil, ""
	}
	factory := m.funnelClientFactory
	prevSocket, prevPort, prevHostPort, prevProxy := m.managedFunnelSocket, m.managedFunnelPort, m.managedFunnelHostPort, m.managedFunnelProxy
	m.mu.Unlock()

	if toCloseSrv != nil {
		_ = toCloseSrv.Close()
	}
	if toCloseLn != nil {
		_ = toCloseLn.Close()
	}

	var listenerErr string
	if needRestart {
		ln, errListen := net.Listen("tcp", desiredAddr)
		if errListen != nil {
			listenerErr = errListen.Error()
			log.Debugf("remote oauth listener: unable to bind %s yet: %v", desiredAddr, errListen)
		} else {
			srv := &http.Server{
				Addr:              desiredAddr,
				Handler:           s.mgmt.RemoteOAuthPublicHandler(),
				ReadHeaderTimeout: muxSniffDeadline,
				IdleTimeout:       serverIdleTimeout,
			}
			m.mu.Lock()
			if m.stopped {
				m.mu.Unlock()
				_ = ln.Close()
				return
			}
			m.addr = desiredAddr
			m.listener = ln
			m.server = srv
			m.mu.Unlock()

			log.Infof("remote oauth listener: serving isolated 404-default handoff on %s", ln.Addr().String())
			go func(activeSrv *http.Server, activeLn net.Listener, boundAddr string) {
				if errServe := activeSrv.Serve(activeLn); errServe != nil && !errors.Is(errServe, http.ErrServerClosed) && !errors.Is(errServe, net.ErrClosed) {
					log.Warnf("remote oauth listener %s stopped: %v", boundAddr, errServe)
				}
				m.mu.Lock()
				if m.listener == activeLn {
					m.listener = nil
					m.server = nil
					m.addr = ""
				}
				m.mu.Unlock()
			}(srv, ln, ln.Addr().String())
		}
	}

	m.mu.Lock()
	listenerActive := m.listener != nil
	boundAddr := ""
	if m.listener != nil {
		boundAddr = m.listener.Addr().String()
	}
	m.mu.Unlock()

	status := managementHandlers.RemoteOAuthRuntimeStatus{
		Enabled:             true,
		Listen:              desiredAddr,
		ListenerActive:      listenerActive,
		ListenerAddr:        boundAddr,
		ListenerError:       listenerErr,
		PublicBaseURL:       strings.TrimRight(strings.TrimSpace(cfg.RemoteOAuth.PublicBaseURL), "/"),
		TailscaleFunnel:     cfg.RemoteOAuth.TailscaleFunnel,
		TailscaleFunnelPort: cfg.RemoteOAuth.EffectiveTailscaleFunnelPort(),
	}

	if cfg.RemoteOAuth.TailscaleFunnel && factory != nil {
		socketPath := cfg.RemoteOAuth.EffectiveTailscaleSocket(cfg.Peers)
		funnelPort := cfg.RemoteOAuth.EffectiveTailscaleFunnelPort()
		proxyTarget := cfg.RemoteOAuth.EffectiveProxyTargetURL()
		if boundAddr != "" && strings.HasSuffix(desiredAddr, ":0") {
			proxyTarget = "http://" + boundAddr
		}

		tsClient := m.funnelClientForSocket(socketPath)
		if tsClient == nil {
			return
		}
		derivedBase, newHostPort, funnelStatus := reconcileTailscaleFunnel(tsClient, funnelPort, proxyTarget)
		status.TailscaleState = funnelStatus.tailscaleState
		status.DNSName = funnelStatus.dnsName
		status.NodeID = funnelStatus.nodeID
		status.HTTPSReady = funnelStatus.httpsReady
		status.FunnelCapable = funnelStatus.funnelCapable
		status.FunnelActive = funnelStatus.funnelActive
		status.FunnelError = funnelStatus.funnelError
		status.SetupLinks = funnelStatus.setupLinks

		if status.PublicBaseURL == "" && derivedBase != "" {
			status.PublicBaseURL = derivedBase
		}

		// Clean up an old managed Funnel route if port, proxy target, or socket changed.
		if prevHostPort != "" && (prevHostPort != newHostPort || prevPort != funnelPort || prevProxy != proxyTarget || strings.TrimSpace(prevSocket) != strings.TrimSpace(socketPath)) {
			if strings.TrimSpace(prevSocket) == strings.TrimSpace(socketPath) {
				cleanupManagedTailscaleFunnel(tsClient, prevPort, prevHostPort, prevProxy)
			} else if factory != nil {
				prevClient := factory(prevSocket)
				cleanupManagedTailscaleFunnel(prevClient, prevPort, prevHostPort, prevProxy)
				closeTailscaleFunnelClient(prevClient)
			}
		}

		ensurer, supportsCertEnsure := tsClient.(peer.TailscaleCertEnsurer)
		explicitPublicBaseURL := strings.TrimSpace(cfg.RemoteOAuth.PublicBaseURL) != ""

		var needCertEnsure bool
		var certDomain string
		var stopCtx context.Context
		m.mu.Lock()
		if funnelStatus.funnelConfigured && newHostPort != "" {
			m.managedFunnelSocket = socketPath
			m.managedFunnelPort = funnelPort
			m.managedFunnelHostPort = newHostPort
			m.managedFunnelProxy = proxyTarget
		} else if !funnelStatus.funnelConfigured {
			m.managedFunnelSocket, m.managedFunnelPort, m.managedFunnelHostPort, m.managedFunnelProxy = "", 0, "", ""
		}
		certReady := !supportsCertEnsure || (funnelStatus.dnsName != "" && m.certVerifiedDomain == funnelStatus.dnsName)
		needCertEnsure = !m.stopped && funnelStatus.funnelActive && funnelStatus.dnsName != "" &&
			supportsCertEnsure &&
			!certReady &&
			!m.certEnsuring &&
			time.Since(m.certAttemptedAt) >= 60*time.Second
		if needCertEnsure {
			m.certAttemptedAt = time.Now()
			m.certEnsuring = true
			m.certError = ""
			certDomain = funnelStatus.dnsName
			stopCtx = m.stopCtx
		}
		status.CertReady = funnelStatus.funnelActive && certReady
		status.CertProvisioning = funnelStatus.funnelActive && m.certEnsuring
		if funnelStatus.funnelActive && !certReady && !m.certEnsuring {
			status.CertError = m.certError
		}
		if !explicitPublicBaseURL {
			status.Ready = status.ListenerActive && status.FunnelActive && status.CertReady && status.PublicBaseURL != ""
		} else {
			status.Ready = status.ListenerActive && status.PublicBaseURL != ""
		}
		logSig := fmt.Sprintf("state=%s dns=%s https=%t funnelCap=%t active=%t certReady=%t certProv=%t certErr=%s ready=%t err=%s",
			status.TailscaleState, status.DNSName, status.HTTPSReady, status.FunnelCapable, status.FunnelActive, status.CertReady, status.CertProvisioning, status.CertError, status.Ready, status.FunnelError)
		m.status = status
		changedLog := m.lastLogSignature != logSig
		if changedLog {
			m.lastLogSignature = logSig
		}
		m.mu.Unlock()

		if changedLog {
			switch {
			case status.Ready:
				log.Infof("remote oauth: Funnel ready at %s (https_ready=%t funnel_capable=%t cert_ready=%t)", status.PublicBaseURL, status.HTTPSReady, status.FunnelCapable, status.CertReady)
			case status.CertProvisioning:
				log.Infof("remote oauth: Funnel configured at %s; requesting TLS certificate via Tailscale ACME", status.PublicBaseURL)
			case status.CertError != "":
				log.Warnf("remote oauth: Funnel TLS certificate error for %s: %s", status.DNSName, status.CertError)
			default:
				log.Warnf("remote oauth: Funnel not ready (state=%s dns=%s https_ready=%t funnel_capable=%t): %s",
					status.TailscaleState, status.DNSName, status.HTTPSReady, status.FunnelCapable, status.FunnelError)
			}
		}

		// Spawn ACME certificate verification/provisioning after m.status is published
		// so fast completions cannot race with and be overwritten by m.status = status.
		if needCertEnsure {
			go func(baseCtx context.Context, domain string, certClient peer.TailscaleCertEnsurer, hasExplicitBase bool) {
				if baseCtx == nil {
					baseCtx = context.Background()
				}
				certCtx, cancelCert := context.WithTimeout(baseCtx, remoteOAuthCertEnsureTimeout)
				errCert := certClient.EnsureCert(certCtx, domain)
				cancelCert()

				m.mu.Lock()
				m.certEnsuring = false
				if errCert != nil {
					m.certError = errCert.Error()
					if m.status.DNSName == domain {
						m.status.CertProvisioning = false
						m.status.CertReady = false
						m.status.CertError = m.certError
						if m.status.TailscaleFunnel && !hasExplicitBase {
							m.status.Ready = false
						}
					}
					m.mu.Unlock()
					log.Warnf("remote oauth: Tailscale TLS cert check for %s failed: %v", domain, errCert)
					return
				}
				m.certVerifiedDomain = domain
				m.certError = ""
				if m.status.DNSName == domain && m.status.FunnelActive {
					m.status.CertProvisioning = false
					m.status.CertReady = true
					m.status.CertError = ""
					if m.status.ListenerActive && m.status.PublicBaseURL != "" {
						m.status.Ready = true
					}
				}
				m.mu.Unlock()
				log.Infof("remote oauth: verified Tailscale TLS certificate for %s", domain)
			}(stopCtx, certDomain, ensurer, explicitPublicBaseURL)
		}
		return
	} else if !cfg.RemoteOAuth.TailscaleFunnel {
		m.mu.Lock()
		cachedClient, cachedSocket := m.cachedFunnelClient, m.cachedFunnelSocket
		m.cachedFunnelClient, m.cachedFunnelSocket = nil, ""
		if prevHostPort != "" && prevProxy != "" {
			m.managedFunnelSocket, m.managedFunnelPort, m.managedFunnelHostPort, m.managedFunnelProxy = "", 0, "", ""
		}
		m.mu.Unlock()
		if prevHostPort != "" && prevProxy != "" {
			if cachedClient != nil && cachedSocket == strings.TrimSpace(prevSocket) {
				cleanupManagedTailscaleFunnel(cachedClient, prevPort, prevHostPort, prevProxy)
				closeTailscaleFunnelClient(cachedClient)
			} else {
				closeTailscaleFunnelClient(cachedClient)
				if factory != nil {
					tmp := factory(prevSocket)
					cleanupManagedTailscaleFunnel(tmp, prevPort, prevHostPort, prevProxy)
					closeTailscaleFunnelClient(tmp)
				}
			}
		} else {
			closeTailscaleFunnelClient(cachedClient)
		}
	}

	status.Ready = status.ListenerActive && status.PublicBaseURL != ""
	m.mu.Lock()
	m.status = status
	m.mu.Unlock()
}

type tailscaleFunnelReconcileResult struct {
	tailscaleState   string
	dnsName          string
	nodeID           string
	httpsReady       bool
	funnelCapable    bool
	funnelConfigured bool
	funnelActive     bool
	funnelError      string
	setupLinks       []managementHandlers.RemoteOAuthSetupLink
}

func formatTailscaleFunnelBaseURL(dnsName string, port int) string {
	dnsName = strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if dnsName == "" {
		return ""
	}
	if port == 443 || port <= 0 {
		return "https://" + dnsName
	}
	return fmt.Sprintf("https://%s:%d", dnsName, port)
}

func reconcileTailscaleFunnel(client peer.TailscaleFunnelClient, funnelPort int, proxyTarget string) (derivedBaseURL string, hostPort string, res tailscaleFunnelReconcileResult) {
	if client == nil {
		res.funnelError = "Tailscale LocalAPI client unavailable"
		return "", "", res
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteOAuthTailscaleQueryTimeout)
	defer cancel()

	tsStatus, errStatus := client.Status(ctx)
	if errStatus != nil {
		res.funnelError = fmt.Sprintf("Unable to reach tailscaled: %v", errStatus)
		return "", "", res
	}
	res.tailscaleState = strings.TrimSpace(tsStatus.BackendState)
	res.funnelCapable = tsStatus.HasFunnelCapability()
	nodeID := ""
	if tsStatus.Self != nil {
		res.dnsName = strings.TrimSuffix(strings.TrimSpace(tsStatus.Self.DNSName), ".")
		nodeID = strings.TrimSpace(tsStatus.Self.NodeID)
		res.nodeID = nodeID
	}
	res.httpsReady = tsStatus.HasCertDomain(res.dnsName) || tsStatus.HasHTTPS()
	if !strings.EqualFold(res.tailscaleState, "Running") {
		if authURL := strings.TrimSpace(tsStatus.AuthURL); authURL != "" {
			res.setupLinks = append(res.setupLinks, managementHandlers.RemoteOAuthSetupLink{
				Label: "Sign in to Tailscale",
				URL:   authURL,
			})
			res.funnelError = fmt.Sprintf("Tailscale requires sign-in (state: %s). Open %s to connect.", res.tailscaleState, authURL)
		} else {
			res.funnelError = fmt.Sprintf("Tailscale is not connected (state: %s). Run 'cliproxyman join-tailscale' to join your tailnet.", res.tailscaleState)
		}
		return "", "", res
	}
	if res.dnsName == "" {
		res.setupLinks = append(res.setupLinks, managementHandlers.RemoteOAuthSetupLink{
			Label: "Enable MagicDNS in Tailscale Admin",
			URL:   "https://login.tailscale.com/admin/dns",
		})
		res.funnelError = "Tailscale MagicDNS name is empty; enable MagicDNS in the Tailscale admin console."
		return "", "", res
	}

	derivedBaseURL = formatTailscaleFunnelBaseURL(res.dnsName, funnelPort)
	hostPort = fmt.Sprintf("%s:%d", res.dnsName, funnelPort)

	serveCfg, etag, errGet := client.GetServeConfig(ctx)
	if errGet != nil {
		res.funnelError = fmt.Sprintf("Unable to read Tailscale Serve/Funnel config: %v", errGet)
		return derivedBaseURL, hostPort, res
	}

	// Wait until both Tailscale HTTPS certificates and Funnel node capability are
	// granted by the tailnet before enabling AllowFunnel on tailscaled. If an older
	// run enabled AllowFunnel prematurely, remove it now so enabling it once ready
	// triggers a clean IngressEnabled false->true transition and dns-01 ACME issuance.
	if !res.httpsReady || !res.funnelCapable {
		if serveCfg.RemoveFunnelProxy(funnelPort, hostPort, proxyTarget) {
			if errClear := client.SetServeConfig(ctx, serveCfg, etag); errClear != nil {
				log.WithError(errClear).Warn("remote oauth: failed to clear premature Funnel route while waiting for tailnet capabilities")
			} else {
				log.Infof("remote oauth: cleared premature Funnel route %s while waiting for HTTPS/Funnel capabilities", hostPort)
			}
		}
		funnelURL := "https://login.tailscale.com/admin/acls"
		if nodeID != "" {
			funnelURL = "https://login.tailscale.com/f/funnel?node=" + nodeID
		}
		if !res.httpsReady {
			res.setupLinks = append(res.setupLinks, managementHandlers.RemoteOAuthSetupLink{
				Label: "Enable Tailscale HTTPS certificates",
				URL:   "https://login.tailscale.com/admin/dns",
			})
		}
		if !res.funnelCapable {
			res.setupLinks = append(res.setupLinks, managementHandlers.RemoteOAuthSetupLink{
				Label: "Confirm Tailscale Funnel for this node",
				URL:   funnelURL,
			})
		}
		if !res.httpsReady && !res.funnelCapable {
			res.funnelError = fmt.Sprintf("Enable HTTPS certificates in Tailscale admin DNS (https://login.tailscale.com/admin/dns) and confirm Funnel for this node (%s).", funnelURL)
			return derivedBaseURL, hostPort, res
		}
		if !res.httpsReady {
			res.funnelError = "Tailscale HTTPS certificates are not enabled for this tailnet. Enable HTTPS in Tailscale admin DNS settings (https://login.tailscale.com/admin/dns)."
			return derivedBaseURL, hostPort, res
		}
		res.funnelError = fmt.Sprintf("Tailscale Funnel confirmation is required for this node. Open %s to enable it.", funnelURL)
		return derivedBaseURL, hostPort, res
	}

	if !serveCfg.HasFunnelProxy(funnelPort, hostPort, proxyTarget) {
		serveCfg.SetFunnelProxy(funnelPort, hostPort, proxyTarget)
		if errSet := client.SetServeConfig(ctx, serveCfg, etag); errSet != nil {
			res.funnelError = fmt.Sprintf("Unable to configure Tailscale Funnel: %v", errSet)
			return derivedBaseURL, hostPort, res
		}
		log.Infof("remote oauth: configured Tailscale Funnel https://%s -> %s", hostPort, proxyTarget)
	}
	res.funnelConfigured = true
	res.funnelActive = true
	return derivedBaseURL, hostPort, res
}

func cleanupManagedTailscaleFunnel(client peer.TailscaleFunnelClient, funnelPort int, hostPort, proxyTarget string) {
	if client == nil || hostPort == "" || proxyTarget == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteOAuthTailscaleQueryTimeout)
	defer cancel()
	serveCfg, etag, errGet := client.GetServeConfig(ctx)
	if errGet != nil || serveCfg == nil {
		return
	}
	if serveCfg.RemoveFunnelProxy(funnelPort, hostPort, proxyTarget) {
		if errSet := client.SetServeConfig(ctx, serveCfg, etag); errSet != nil {
			log.WithError(errSet).Warn("remote oauth: failed to remove Tailscale Funnel route")
		} else {
			log.Infof("remote oauth: removed managed Tailscale Funnel route %s", hostPort)
		}
	}
}

// StopRemoteOAuthListener shuts down the isolated remote OAuth listener so a
// successor process taking over during seamless upgrade can bind it immediately.
// It intentionally leaves Tailscale Funnel's serve-config intact so takeover is seamless.
func (s *Server) StopRemoteOAuthListener(ctx context.Context) {
	s.stopRemoteOAuthListener(ctx)
}

func (s *Server) stopRemoteOAuthListener(ctx context.Context) {
	if s == nil || s.remoteOAuthListener == nil {
		return
	}
	m := s.remoteOAuthListener
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	close(m.stopCh)
	srv := m.server
	ln := m.listener
	cachedClient := m.cachedFunnelClient
	stopCancel := m.stopCancel
	m.server = nil
	m.listener = nil
	m.addr = ""
	m.cachedFunnelClient = nil
	m.cachedFunnelSocket = ""
	m.mu.Unlock()

	if stopCancel != nil {
		stopCancel()
	}
	closeTailscaleFunnelClient(cachedClient)

	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = srv.Close()
		}
	}
	if ln != nil {
		_ = ln.Close()
	}
}
