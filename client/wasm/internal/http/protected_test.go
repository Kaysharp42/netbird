package http

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	netbird "github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

type fakePortalClient struct {
	cfg    profilemanager.Config
	sync   *mgmProto.SyncResponse
	portal func() (*wgbackend.NetstackNet, netip.Addr, error)
}

func (f *fakePortalClient) GetConfig() (profilemanager.Config, error) { return f.cfg, nil }

func (f *fakePortalClient) GetLatestSyncResponse() (*mgmProto.SyncResponse, error) {
	return f.sync, nil
}

func (f *fakePortalClient) PortalNet() (*wgbackend.NetstackNet, netip.Addr, error) {
	if f.portal == nil {
		return nil, netip.Addr{}, errOffline
	}
	return f.portal()
}

func resetDiscovery(t *testing.T) {
	t.Helper()
	discovery.Lock()
	discovery.origins = nil
	discovery.Unlock()
	t.Cleanup(func() {
		discovery.Lock()
		discovery.origins = nil
		discovery.Unlock()
	})
}

func testPortalClient(t *testing.T, management string) *fakePortalClient {
	t.Helper()
	u, err := url.Parse(management)
	require.NoError(t, err)
	return &fakePortalClient{
		cfg: profilemanager.Config{ManagementURL: u},
		sync: &mgmProto.SyncResponse{
			NetworkMap: &mgmProto.NetworkMap{PeerConfig: &mgmProto.PeerConfig{
				Address: "100.64.0.10/16",
				Fqdn:    "peer.example.",
			}},
			NetbirdConfig: &mgmProto.NetbirdConfig{
				Signal: &mgmProto.HostConfig{Uri: "https://signal.example:443"},
			},
		},
	}
}

func TestProtectedHostsEmptyDiscoveryAndAlias(t *testing.T) {
	resetDiscovery(t)
	client := testPortalClient(t, "https://mgmt.example/path")
	deny, err := protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err, "empty discovery must not block every dial")
	for _, host := range []string{"mgmt.example", "signal.example", "peer.example", "100.64.0.10", "100.64.255.254", "100.64.255.255"} {
		require.True(t, deny[host], host)
	}
	answers := map[string][]string{
		"mgmt.example": {"192.0.2.9"},
		"alias.test":   {"192.0.2.9"},
		"app.test":     {"192.0.2.1"},
	}
	var dials []netip.AddrPort
	r := route{
		deny: deny,
		lookup: func(_ context.Context, host string) ([]string, error) {
			return answers[host], nil
		},
		connect: func(_ context.Context, a netip.AddrPort) (net.Conn, error) {
			dials = append(dials, a)
			return nil, errOffline
		},
	}
	_, err = r.dial(t.Context(), "alias.test:80")
	require.ErrorIs(t, err, errBlocked)
	_, err = r.dial(t.Context(), "192.0.2.9:80")
	require.ErrorIs(t, err, errBlocked)
	require.Empty(t, dials)
	_, err = r.dial(t.Context(), "app.test:80")
	require.ErrorIs(t, err, errOffline)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:80")}, dials)
}

func TestRememberSSOSurvivesMalformedAndHugeRefresh(t *testing.T) {
	resetDiscovery(t)
	client := testPortalClient(t, "https://mgmt.example")
	RememberSSO("https://mgmt.example", netbird.SSOFlow{
		TokenEndpoint:         "https://idp.example/token",
		AuthorizationEndpoint: "https://login.idp.example/auth",
	})
	deny, err := protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["idp.example"])
	require.True(t, deny["login.idp.example"])

	// A malformed refresh must keep the last good endpoints.
	RememberSSO("https://mgmt.example", netbird.SSOFlow{TokenEndpoint: "https://"})
	deny, err = protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["idp.example"])
	require.True(t, deny["login.idp.example"])
	require.True(t, deny["mgmt.example"])

	// Accumulating past the host cap must not clear protection either.
	for i := range maxProtectedHosts + 4 {
		RememberSSO("https://mgmt.example", netbird.SSOFlow{
			TokenEndpoint: fmt.Sprintf("https://idp%d.example/token", i),
		})
	}
	deny, err = protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["idp.example"])
	require.True(t, deny["login.idp.example"])
	require.True(t, deny["mgmt.example"])
	require.LessOrEqual(t, countHosts(deny), maxProtectedHosts+8, "protected list stays bounded")
}

func countHosts(deny map[string]bool) int {
	n := 0
	for host := range deny {
		if _, err := netip.ParseAddr(host); err != nil {
			n++
		}
	}
	return n
}

func TestRememberProtectedEndpointsSeedsReconnect(t *testing.T) {
	resetDiscovery(t)
	client := testPortalClient(t, "https://mgmt.example")
	endpoints := []string{"https://idp.example/token", "https://login.idp.example/auth"}
	require.NoError(t, RememberProtectedEndpoints("https://mgmt.example", endpoints))
	deny, err := protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["idp.example"])
	require.True(t, deny["login.idp.example"])
	require.True(t, deny["mgmt.example"])

	// Seeding another origin is additive and cannot remove management protection.
	require.NoError(t, RememberProtectedEndpoints("https://other.example", []string{"https://other-idp.example/token"}))
	deny, err = protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["mgmt.example"])
	require.True(t, deny["idp.example"])
	require.False(t, deny["other-idp.example"])

	require.ErrorIs(t, RememberProtectedEndpoints("https://mgmt.example", []string{"https://"}), errProtected)
	deny, err = protectedHosts(client, netip.MustParseAddr("100.64.0.10"))
	require.NoError(t, err)
	require.True(t, deny["mgmt.example"])
	require.True(t, deny["idp.example"])
}

func TestPortalDialOfflineAndBusy(t *testing.T) {
	resetDiscovery(t)
	client := testPortalClient(t, "https://mgmt.example")
	dialFn := portalDial(client)
	_, err := dialFn(t.Context(), "app.test:80")
	require.ErrorIs(t, err, errOffline)

	entered := make(chan struct{}, maxLive)
	release := make(chan struct{})
	client.portal = func() (*wgbackend.NetstackNet, netip.Addr, error) {
		entered <- struct{}{}
		<-release
		return nil, netip.Addr{}, errOffline
	}
	errs := make(chan error, maxLive)
	for range maxLive {
		go func() {
			_, err := dialFn(context.Background(), "app.test:80")
			errs <- err
		}()
	}
	for range maxLive {
		<-entered
	}
	_, err = dialFn(t.Context(), "app.test:80")
	var f failure
	require.ErrorAs(t, err, &f)
	require.Equal(t, failure{busy, dial}, f)
	close(release)
	for range maxLive {
		require.ErrorIs(t, <-errs, errOffline)
	}
}
