package embed

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/netbirdio/netbird/management/internals/server/config"
)

func TestGetSSOFlowAgainstManagement(t *testing.T) {
	providerConfig := config.ProviderConfig{
		ClientID:              "client",
		Audience:              "aud",
		AuthorizationEndpoint: "https://idp.example/authorize",
		DeviceAuthEndpoint:    "https://idp.example/device",
		TokenEndpoint:         "https://idp.example/token",
		Scope:                 "openid email",
		RedirectURLs:          []string{"http://localhost:53000/"},
	}
	withSecret := providerConfig
	withSecret.ClientSecret = "super-secret"
	id, err := GenerateIdentity()
	require.NoError(t, err)

	run := func(t *testing.T, mutate func(*config.Config), identity *Identity, forceDevice bool) (SSOFlow, error) {
		t.Helper()
		addr, _ := startManagement(t, startSignal(t, false), mutate)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		return GetSSOFlow(ctx, "http://"+addr, identity, forceDevice, false)
	}
	both := func(c *config.Config) {
		c.PKCEAuthorizationFlow = &config.PKCEAuthorizationFlow{ProviderConfig: providerConfig}
		c.DeviceAuthorizationFlow = &config.DeviceAuthorizationFlow{Provider: "hosted", ProviderConfig: providerConfig}
	}

	t.Run("pkce with throwaway key", func(t *testing.T) {
		flow, err := run(t, both, nil, false)
		require.NoError(t, err)
		assert.Equal(t, SSOFlowPKCE, flow.Kind)
		assert.Equal(t, providerConfig.AuthorizationEndpoint, flow.AuthorizationEndpoint)
		assert.Equal(t, providerConfig.RedirectURLs, flow.RedirectURLs)
	})
	t.Run("pkce with identity", func(t *testing.T) {
		flow, err := run(t, both, &id, false)
		require.NoError(t, err)
		assert.Equal(t, SSOFlowPKCE, flow.Kind)
	})
	t.Run("device fallback", func(t *testing.T) {
		flow, err := run(t, func(c *config.Config) {
			c.DeviceAuthorizationFlow = &config.DeviceAuthorizationFlow{Provider: "hosted", ProviderConfig: providerConfig}
		}, nil, false)
		require.NoError(t, err)
		assert.Equal(t, SSOFlowDevice, flow.Kind)
		assert.Equal(t, providerConfig.DeviceAuthEndpoint, flow.DeviceAuthEndpoint)
	})
	t.Run("force device", func(t *testing.T) {
		flow, err := run(t, both, nil, true)
		require.NoError(t, err)
		assert.Equal(t, SSOFlowDevice, flow.Kind)
	})
	t.Run("not configured", func(t *testing.T) {
		_, err := run(t, func(*config.Config) {}, nil, false)
		assert.Equal(t, SSOErrNotConfigured, ssoCode(t, err))
	})
	t.Run("client secret", func(t *testing.T) {
		_, err := run(t, func(c *config.Config) {
			c.PKCEAuthorizationFlow = &config.PKCEAuthorizationFlow{ProviderConfig: withSecret}
		}, nil, false)
		require.ErrorIs(t, err, ErrClientSecretNotSupported)
		assert.NotContains(t, err.Error(), "super-secret")
	})
}

// The test management server has no JWT validator, so it rejects every token. That
// is enough to show a running client forwards the token and reports management's status.
func TestExtendAuthSessionRejected(t *testing.T) {
	addr, _ := startManagement(t, startSignal(t, true))
	client, err := New(Options{
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + addr,
		WireguardPort: new(int),
		DeviceName:    "embed-extend-test",
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(ctx) })

	deadline, err := client.ExtendAuthSession(ctx, "not-a-jwt")
	require.Error(t, err)
	assert.True(t, deadline.IsZero())
	code, message := AuthSessionErrorInfo(err)
	assert.Equal(t, codes.Internal.String(), code)
	assert.Contains(t, message, "missing auth manager")
	assert.NotContains(t, err.Error(), "not-a-jwt")
	assert.True(t, client.SessionDeadline().IsZero(), "a rejected token must not set a deadline")
}
