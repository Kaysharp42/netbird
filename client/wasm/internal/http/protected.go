package http

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	nbnet "github.com/netbirdio/netbird/client/net"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"

	netbird "github.com/netbirdio/netbird/client/embed"
)

var errProtected = errors.New("invalid protected endpoints")

const (
	maxProtectedHosts   = 16
	maxProtectedOrigins = 8
)

type protectedOrigin struct {
	origin *url.URL
	hosts  map[string]bool
}

// SSO discovery precedes construction of the client. Keep host names per
// management origin only; a cold reconnect must seed the saved endpoints
// again, and management is always protected from the client config. Entries
// are never removed, so one refresh or seed cannot unprotect an endpoint.
var discovery struct {
	sync.Mutex
	origins []protectedOrigin
}

// RememberSSO protects the IdP endpoints learned by this WASM instance. A
// malformed refresh keeps the last good list instead of clearing protection.
func RememberSSO(management string, flow netbird.SSOFlow) {
	_ = rememberProtected(management, []string{flow.TokenEndpoint, flow.AuthorizationEndpoint, flow.DeviceAuthEndpoint})
}

// RememberProtectedEndpoints seeds saved IdP/control endpoints before start.
// Entries are additive for the same management origin and never remove the
// management host protected by protectedHosts.
func RememberProtectedEndpoints(management string, endpoints []string) error {
	if len(endpoints) == 0 {
		return nil
	}
	return rememberProtected(management, endpoints)
}

func rememberProtected(management string, endpoints []string) error {
	u, err := url.Parse(management)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errProtected
	}
	additions := make(map[string]bool)
	for _, endpoint := range endpoints {
		if endpoint == "" {
			continue
		}
		host, ok := endpointHost(endpoint)
		if !ok {
			return errProtected
		}
		additions[host] = true
	}

	discovery.Lock()
	defer discovery.Unlock()
	index := -1
	for i := range discovery.origins {
		if profilemanager.SameServiceURL(u, discovery.origins[i].origin) {
			index = i
			break
		}
	}
	candidate := make(map[string]bool)
	if index >= 0 {
		for host := range discovery.origins[index].hosts {
			candidate[host] = true
		}
	}
	for host := range additions {
		candidate[host] = true
	}
	if len(candidate) > maxProtectedHosts {
		return errProtected
	}
	if index < 0 {
		if len(discovery.origins) >= maxProtectedOrigins {
			return errProtected
		}
		discovery.origins = append(discovery.origins, protectedOrigin{
			origin: &url.URL{Scheme: u.Scheme, Host: u.Host},
			hosts:  candidate,
		})
		return nil
	}
	discovery.origins[index].hosts = candidate
	return nil
}

func endpointHost(endpoint string) (string, bool) {
	if endpoint == "" {
		return "", false
	}
	if !strings.Contains(endpoint, "://") {
		for _, prefix := range []string{"stun:", "stuns:", "turn:", "turns:"} {
			endpoint = strings.TrimPrefix(endpoint, prefix)
		}
		endpoint = "//" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return host, true
}

func denyEndpoint(deny map[string]bool, endpoint string) bool {
	host, ok := endpointHost(endpoint)
	if !ok {
		return false
	}
	deny[host] = true
	return true
}

type portalClient interface {
	GetConfig() (profilemanager.Config, error)
	GetLatestSyncResponse() (*mgmProto.SyncResponse, error)
}

type portalDialClient interface {
	portalClient
	PortalNet() (*wgbackend.NetstackNet, netip.Addr, error)
}

func protectedHosts(client portalClient, local netip.Addr) (map[string]bool, error) {
	cfg, err := client.GetConfig()
	if err != nil || cfg.ManagementURL == nil {
		return nil, errOffline
	}
	mgmt := cfg.ManagementURL
	deny := make(map[string]bool)
	if !denyEndpoint(deny, mgmt.String()) {
		return nil, errBlocked
	}
	discovery.Lock()
	for i := range discovery.origins {
		if profilemanager.SameServiceURL(discovery.origins[i].origin, mgmt) {
			for host := range discovery.origins[i].hosts {
				deny[host] = true
			}
		}
	}
	discovery.Unlock()
	update, err := client.GetLatestSyncResponse()
	if err != nil {
		return nil, errOffline
	}
	pc := update.GetNetworkMap().GetPeerConfig()
	if pc == nil {
		pc = update.GetPeerConfig()
	}
	prefix, err := netip.ParsePrefix(pc.GetAddress())
	if err != nil || !local.Is4() || prefix.Addr().Unmap() != local {
		return nil, errBlocked
	}
	service, err := nbnet.GetLastIPFromNetwork(prefix, 1)
	if err != nil {
		return nil, errBlocked
	}
	deny[local.String()], deny[service.String()], deny[service.Next().String()] = true, true, true
	deny[strings.TrimSuffix(strings.ToLower(pc.GetFqdn()), ".")] = true
	if v6 := pc.GetAddressV6(); len(v6) != 0 {
		ip, err := netiputil.DecodeAddr(v6)
		if err != nil || !ip.Is6() {
			return nil, errBlocked
		}
		deny[ip.String()] = true
	}
	conf := update.GetNetbirdConfig()
	if !denyEndpoint(deny, conf.GetSignal().GetUri()) {
		return nil, errBlocked
	}
	for _, endpoint := range conf.GetRelay().GetUrls() {
		if !denyEndpoint(deny, endpoint) {
			return nil, errBlocked
		}
	}
	for _, endpoint := range conf.GetStuns() {
		if !denyEndpoint(deny, endpoint.GetUri()) {
			return nil, errBlocked
		}
	}
	for _, endpoint := range conf.GetTurns() {
		if !denyEndpoint(deny, endpoint.GetHostConfig().GetUri()) {
			return nil, errBlocked
		}
	}
	if flow := conf.GetFlow().GetUrl(); flow != "" && !denyEndpoint(deny, flow) {
		return nil, errBlocked
	}
	return deny, nil
}

func portalDial(client portalDialClient) dialFunc {
	// Netstack UDP lookups can outlive cancellation until their socket deadline.
	// Keep those in the dial budget, even after the promise settles.
	slots := make(chan struct{}, maxLive)
	return func(ctx context.Context, address string) (net.Conn, error) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil, failure{busy, dial}
		}
		stack, local, err := client.PortalNet()
		if err != nil || stack == nil {
			return nil, errOffline
		}
		deny, err := protectedHosts(client, local.Unmap())
		if err != nil {
			return nil, err
		}
		r := route{
			deny: deny, lookup: stack.LookupContextHost,
			connect: func(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
				return stack.DialContextTCPAddrPort(ctx, target)
			},
		}
		return r.dial(ctx, address)
	}
}
