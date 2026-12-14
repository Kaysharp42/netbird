package embed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

type fakeFlowSource struct {
	pkce        *mgmProto.PKCEAuthorizationFlow
	pkceErr     error
	device      *mgmProto.DeviceAuthorizationFlow
	deviceErr   error
	pkceCalls   int
	deviceCalls int
	gotExtend   bool
}

func (f *fakeFlowSource) GetPKCEAuthorizationFlow(sessionExtend bool) (*mgmProto.PKCEAuthorizationFlow, error) {
	f.pkceCalls++
	f.gotExtend = sessionExtend
	return f.pkce, f.pkceErr
}

func (f *fakeFlowSource) GetDeviceAuthorizationFlow() (*mgmProto.DeviceAuthorizationFlow, error) {
	f.deviceCalls++
	return f.device, f.deviceErr
}

func pkceProto() *mgmProto.PKCEAuthorizationFlow {
	return &mgmProto.PKCEAuthorizationFlow{ProviderConfig: &mgmProto.ProviderConfig{
		ClientID:              "client",
		Audience:              "aud",
		AuthorizationEndpoint: "https://idp.example/authorize",
		TokenEndpoint:         "https://idp.example/token",
		Scope:                 "openid profile",
		RedirectURLs:          []string{"http://localhost:53000/"},
		UseIDToken:            true,
		LoginFlag:             1,
	}}
}

func deviceProto() *mgmProto.DeviceAuthorizationFlow {
	return &mgmProto.DeviceAuthorizationFlow{ProviderConfig: &mgmProto.ProviderConfig{
		ClientID:           "client",
		Audience:           "aud",
		DeviceAuthEndpoint: "https://idp.example/device",
		TokenEndpoint:      "https://idp.example/token",
	}}
}

func ssoCode(t *testing.T, err error) SSOFlowErrorCode {
	t.Helper()
	var ssoErr *SSOFlowError
	require.ErrorAs(t, err, &ssoErr)
	return ssoErr.Code
}

func TestFetchSSOFlowPKCE(t *testing.T) {
	src := &fakeFlowSource{pkce: pkceProto()}
	flow, err := fetchSSOFlow(src, false, true)
	require.NoError(t, err)
	assert.Equal(t, SSOFlow{
		Kind:                  SSOFlowPKCE,
		ClientID:              "client",
		Audience:              "aud",
		Scope:                 "openid profile",
		AuthorizationEndpoint: "https://idp.example/authorize",
		TokenEndpoint:         "https://idp.example/token",
		RedirectURLs:          []string{"http://localhost:53000/"},
		UseIDToken:            true,
		LoginFlag:             1,
	}, flow)
	assert.True(t, src.gotExtend, "sessionExtend must reach management")
	assert.Zero(t, src.deviceCalls)
}

func TestFetchSSOFlowDeviceFallback(t *testing.T) {
	for _, code := range []codes.Code{codes.NotFound, codes.Unimplemented} {
		t.Run(code.String(), func(t *testing.T) {
			src := &fakeFlowSource{pkceErr: status.Error(code, "none"), device: deviceProto()}
			flow, err := fetchSSOFlow(src, false, false)
			require.NoError(t, err)
			assert.Equal(t, SSOFlowDevice, flow.Kind)
			assert.Equal(t, "https://idp.example/device", flow.DeviceAuthEndpoint)
			assert.Equal(t, "openid", flow.Scope, "empty scope defaults like the desktop client")
			assert.Equal(t, []string{}, flow.RedirectURLs)
		})
	}
}

func TestFetchSSOFlowForceDevice(t *testing.T) {
	src := &fakeFlowSource{pkce: pkceProto(), device: deviceProto()}
	flow, err := fetchSSOFlow(src, true, false)
	require.NoError(t, err)
	assert.Equal(t, SSOFlowDevice, flow.Kind)
	assert.Zero(t, src.pkceCalls, "forceDevice must not ask for PKCE")
}

func TestFetchSSOFlowRejectsClientSecret(t *testing.T) {
	t.Run("pkce", func(t *testing.T) {
		p := pkceProto()
		p.ProviderConfig.ClientSecret = "super-secret" //nolint:staticcheck
		src := &fakeFlowSource{pkce: p, device: deviceProto()}
		_, err := fetchSSOFlow(src, false, false)
		require.ErrorIs(t, err, ErrClientSecretNotSupported)
		assert.Equal(t, SSOErrClientSecret, ssoCode(t, err))
		assert.NotContains(t, err.Error(), "super-secret")
		assert.Zero(t, src.deviceCalls, "a secret-bearing PKCE config must not fall back to device")
	})
	t.Run("device", func(t *testing.T) {
		d := deviceProto()
		d.ProviderConfig.ClientSecret = "super-secret" //nolint:staticcheck
		_, err := fetchSSOFlow(&fakeFlowSource{device: d}, true, false)
		require.ErrorIs(t, err, ErrClientSecretNotSupported)
		assert.Equal(t, SSOErrClientSecret, ssoCode(t, err))
	})
	t.Run("device after pkce fallback", func(t *testing.T) {
		d := deviceProto()
		d.ProviderConfig.ClientSecret = "super-secret" //nolint:staticcheck
		src := &fakeFlowSource{pkceErr: status.Error(codes.NotFound, "none"), device: d}
		_, err := fetchSSOFlow(src, false, false)
		assert.Equal(t, SSOErrClientSecret, ssoCode(t, err))
	})
}

func TestFetchSSOFlowInvalidConfig(t *testing.T) {
	for name, mutate := range map[string]func(*mgmProto.ProviderConfig){
		"client id":      func(c *mgmProto.ProviderConfig) { c.ClientID = "" },
		"token endpoint": func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "" },
		"authorize":      func(c *mgmProto.ProviderConfig) { c.AuthorizationEndpoint = "" },
		"scope":          func(c *mgmProto.ProviderConfig) { c.Scope = "" },
		"redirects":      func(c *mgmProto.ProviderConfig) { c.RedirectURLs = nil },
		"authorize http": func(c *mgmProto.ProviderConfig) { c.AuthorizationEndpoint = "http://idp.example/authorize" },
		"token http":     func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "http://idp.example/token" },
		"authorize bare": func(c *mgmProto.ProviderConfig) { c.AuthorizationEndpoint = "idp.example/authorize" },
		"token no host":  func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "https:///token" },
	} {
		t.Run("pkce "+name, func(t *testing.T) {
			p := pkceProto()
			mutate(p.ProviderConfig)
			_, err := fetchSSOFlow(&fakeFlowSource{pkce: p}, false, false)
			assert.Equal(t, SSOErrInvalidConfig, ssoCode(t, err))
		})
	}
	for name, mutate := range map[string]func(*mgmProto.ProviderConfig){
		"audience":        func(c *mgmProto.ProviderConfig) { c.Audience = "" },
		"client id":       func(c *mgmProto.ProviderConfig) { c.ClientID = "" },
		"token endpoint":  func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "" },
		"device endpoint": func(c *mgmProto.ProviderConfig) { c.DeviceAuthEndpoint = "" },
		"device http":     func(c *mgmProto.ProviderConfig) { c.DeviceAuthEndpoint = "http://idp.example/device" },
		"token http":      func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "http://idp.example/token" },
		"token ftp":       func(c *mgmProto.ProviderConfig) { c.TokenEndpoint = "ftp://idp.example/token" },
	} {
		t.Run("device "+name, func(t *testing.T) {
			d := deviceProto()
			mutate(d.ProviderConfig)
			_, err := fetchSSOFlow(&fakeFlowSource{device: d}, true, false)
			assert.Equal(t, SSOErrInvalidConfig, ssoCode(t, err))
		})
	}
	_, err := fetchSSOFlow(&fakeFlowSource{pkce: &mgmProto.PKCEAuthorizationFlow{}}, false, false)
	assert.Equal(t, SSOErrInvalidConfig, ssoCode(t, err), "a missing provider config is invalid")
}

func TestFetchSSOFlowEndpointSchemes(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		"https://idp.example/x":          true,
		"http://localhost:8080/x":        true,
		"http://LOCALHOST/x":             true,
		"http://127.0.0.1:5556/x":        true,
		"http://127.8.9.10/x":            true,
		"http://[::1]:5556/x":            true,
		"http://idp.example/x":           false,
		"http://localhost.evil.example/": false,
		"http://127.0.0.1.evil.example/": false,
		"http://10.0.0.1/x":              false,
		"http://0.0.0.0/x":               false,
		"ftp://idp.example/x":            false,
		"javascript:alert(1)":            false,
		"//idp.example/x":                false,
		"idp.example/x":                  false,
		"https:///x":                     false,
		"https://%zz/x":                  false,
	} {
		t.Run(endpoint, func(t *testing.T) {
			p := pkceProto()
			p.ProviderConfig.AuthorizationEndpoint = endpoint
			_, err := fetchSSOFlow(&fakeFlowSource{pkce: p}, false, false)
			d := deviceProto()
			d.ProviderConfig.DeviceAuthEndpoint = endpoint
			_, derr := fetchSSOFlow(&fakeFlowSource{device: d}, true, false)
			if ok {
				assert.NoError(t, err, "pkce authorization endpoint")
				assert.NoError(t, derr, "device endpoint")
				return
			}
			assert.Equal(t, SSOErrInvalidConfig, ssoCode(t, err))
			assert.ErrorContains(t, err, "Authorization Auth Endpoint must be an https URL")
			assert.Equal(t, SSOErrInvalidConfig, ssoCode(t, derr))
			assert.ErrorContains(t, derr, "Device Auth Endpoint must be an https URL")
			assert.NotContains(t, err.Error(), endpoint, "the error names the field, not the value")
		})
	}
}

func TestFetchSSOFlowRedirectURLsNotValidated(t *testing.T) {
	p := pkceProto()
	p.ProviderConfig.RedirectURLs = []string{"http://evil.example/cb", "chrome-extension://abc/"}
	flow, err := fetchSSOFlow(&fakeFlowSource{pkce: p}, false, false)
	require.NoError(t, err)
	assert.Equal(t, p.ProviderConfig.RedirectURLs, flow.RedirectURLs, "redirect URLs pass through for the caller to choose")
}

func TestFetchSSOFlowErrorCodes(t *testing.T) {
	notFound := status.Error(codes.NotFound, "none")
	for _, tc := range []struct {
		name      string
		pkceErr   error
		deviceErr error
		want      SSOFlowErrorCode
	}{
		{"neither flow configured", notFound, status.Error(codes.Unimplemented, "x"), SSOErrNotConfigured},
		{"unavailable on pkce", status.Error(codes.Unavailable, "down"), nil, SSOErrUnreachable},
		{"wrapped unavailable", fmt.Errorf("failed getting key: %w", status.Error(codes.Unavailable, "down")), nil, SSOErrUnreachable},
		{"deadline on pkce", status.Error(codes.DeadlineExceeded, "slow"), nil, SSOErrUnreachable},
		{"context deadline", fmt.Errorf("rpc: %w", context.DeadlineExceeded), nil, SSOErrUnreachable},
		{"unavailable on device", notFound, status.Error(codes.Unavailable, "down"), SSOErrUnreachable},
		{"client not ready on pkce", errors.New("no connection to management in order to get pkce authorization flow"), nil, SSOErrUnreachable},
		{"client not ready on device", notFound, errors.New("no connection to management in order to get device authorization flow"), SSOErrUnreachable},
		{"server failure", status.Error(codes.Internal, "boom"), nil, SSOErrManagement},
		{"invalid argument", status.Error(codes.InvalidArgument, "bad"), nil, SSOErrManagement},
		{"plain error", fmt.Errorf("decrypt failed"), nil, SSOErrManagement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeFlowSource{pkceErr: tc.pkceErr, deviceErr: tc.deviceErr}
			_, err := fetchSSOFlow(src, false, false)
			assert.Equal(t, tc.want, ssoCode(t, err))
			if tc.deviceErr == nil {
				assert.Zero(t, src.deviceCalls, "only NotFound or Unimplemented may fall back")
			}
		})
	}
}

func TestSSOFlowJSON(t *testing.T) {
	flow, err := fetchSSOFlow(&fakeFlowSource{device: deviceProto()}, true, false)
	require.NoError(t, err)
	raw, err := json.Marshal(flow)
	require.NoError(t, err)
	assert.JSONEq(t, `{"kind":"device","clientID":"client","audience":"aud","scope":"openid",
		"authorizationEndpoint":"","deviceAuthEndpoint":"https://idp.example/device",
		"tokenEndpoint":"https://idp.example/token","redirectURLs":[],"useIDToken":false,
		"disablePromptLogin":false,"loginFlag":0}`, string(raw))
	assert.NotContains(t, string(raw), "ecret")
}

func TestGetSSOFlowArguments(t *testing.T) {
	_, err := GetSSOFlow(t.Context(), "", nil, false, false)
	assert.Equal(t, SSOErrInvalidArgument, ssoCode(t, err))

	_, err = GetSSOFlow(t.Context(), "ftp://example.com", nil, false, false)
	assert.Equal(t, SSOErrInvalidArgument, ssoCode(t, err))

	bad := Identity{WireGuardKey: "bad-key-material"}
	_, err = GetSSOFlow(t.Context(), "http://127.0.0.1:1", &bad, false, false)
	assert.Equal(t, SSOErrInvalidArgument, ssoCode(t, err))
	assert.NotContains(t, err.Error(), bad.WireGuardKey)
}

func TestGetSSOFlowUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	_, err := GetSSOFlow(ctx, "http://127.0.0.1:1", nil, false, false)
	assert.Equal(t, SSOErrUnreachable, ssoCode(t, err))
}
