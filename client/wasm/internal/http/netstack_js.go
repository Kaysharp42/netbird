package http

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall/js"

	netbird "github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/shared/netiputil"
)

// SSO discovery precedes construction of the client. Keep only host names
// for the active management origin; a cold reconnect needs discovery again.
var discovery struct {
	sync.Mutex
	origin *url.URL
	hosts  map[string]bool
}

// RememberSSO protects the IdP endpoints learned by this WASM instance.
func RememberSSO(management string, flow netbird.SSOFlow) {
	u, err := url.Parse(management)
	if err != nil {
		return
	}
	discovery.Lock()
	defer discovery.Unlock()
	if !profilemanager.SameServiceURL(u, discovery.origin) {
		discovery.origin = &url.URL{Scheme: u.Scheme, Host: u.Host}
		discovery.hosts = make(map[string]bool)
	}
	if discovery.hosts == nil {
		return
	}
	for _, endpoint := range []string{flow.TokenEndpoint, flow.AuthorizationEndpoint, flow.DeviceAuthEndpoint} {
		if endpoint != "" && (!denyEndpoint(discovery.hosts, endpoint) || len(discovery.hosts) > 16) {
			discovery.hosts = nil
			return
		}
	}
}

func denyEndpoint(deny map[string]bool, endpoint string) bool {
	if !strings.Contains(endpoint, "://") {
		for _, prefix := range []string{"stun:", "stuns:", "turn:", "turns:"} {
			endpoint = strings.TrimPrefix(endpoint, prefix)
		}
		endpoint = "//" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	deny[host] = true
	return true
}

func protectedHosts(client *netbird.Client, local netip.Addr) (map[string]bool, error) {
	cfg, err := client.GetConfig()
	if err != nil || cfg.ManagementURL == nil {
		return nil, errOffline
	}
	mgmt := cfg.ManagementURL
	deny := make(map[string]bool)
	discovery.Lock()
	if profilemanager.SameServiceURL(discovery.origin, mgmt) {
		for host := range discovery.hosts {
			deny[host] = true
		}
	}
	discovery.Unlock()
	// Without remembered discovery hosts the IdP endpoints are unknown, so fail closed.
	if len(deny) == 0 || !denyEndpoint(deny, mgmt.String()) {
		return nil, errBlocked
	}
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

func portalDial(client *netbird.Client) dialFunc {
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

// Attach installs the pull API and returns the client lifecycle hooks.
func Attach(obj map[string]any, client *netbird.Client) (beginStart func() func(), stop func()) {
	s := &streams{
		stopped:   true,
		transport: func() *http.Transport { return client.NewHTTPClient().Transport.(*http.Transport) },
		connect:   portalDial(client),
	}
	obj["openRequest"] = js.FuncOf(s.openJS)
	obj["readRequest"] = js.FuncOf(s.readJS)
	obj["abortRequest"] = js.FuncOf(func(_ js.Value, args []js.Value) any {
		s.abort(jsID(args))
		return js.Undefined()
	})
	return s.beginStart, s.stop
}
