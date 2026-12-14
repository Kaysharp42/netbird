package embed

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/netbirdio/netbird/management/internals/server/config"
	nbauth "github.com/netbirdio/netbird/management/server/auth"
	"github.com/netbirdio/netbird/management/server/store"
	sharedauth "github.com/netbirdio/netbird/shared/auth"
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

const (
	extendTestUserID    = "f4f6d672-63fb-11ec-90d6-0242ac120003"
	extendTestAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	extendTestJWT       = "valid-test-jwt"
	extendTestExpiry    = 24 * time.Hour
)

// startExtendHarness starts management with a JWT validator that accepts only
// extendTestJWT for the account's user, login expiration enabled, and a client
// enrolled with that JWT.
func startExtendHarness(t *testing.T) (*Client, store.Store) {
	t.Helper()
	authManager := &nbauth.MockManager{
		ValidateAndParseTokenFunc: func(_ context.Context, value string) (sharedauth.UserAuth, *jwt.Token, error) {
			if value != extendTestJWT {
				return sharedauth.UserAuth{}, nil, errors.New("unknown token")
			}
			return sharedauth.UserAuth{UserId: extendTestUserID, AccountId: extendTestAccountID}, &jwt.Token{}, nil
		},
		EnsureUserAccessByJWTGroupsFunc: func(_ context.Context, userAuth sharedauth.UserAuth, _ *jwt.Token) (sharedauth.UserAuth, error) {
			return userAuth, nil
		},
	}
	addr, db := startManagementAuth(t, startSignal(t, true), authManager)

	settings, err := db.GetAccountSettings(t.Context(), store.LockingStrengthNone, extendTestAccountID)
	require.NoError(t, err)
	settings.PeerLoginExpirationEnabled = true
	settings.PeerLoginExpiration = extendTestExpiry
	require.NoError(t, db.SaveAccountSettings(t.Context(), extendTestAccountID, settings))

	id, err := GenerateIdentity()
	require.NoError(t, err)
	client, err := New(Options{
		JWTToken:      extendTestJWT,
		Identity:      &id,
		ManagementURL: "http://" + addr,
		WireguardPort: new(int),
		DeviceName:    "embed-extend-test",
	})
	require.NoError(t, err)

	startCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	require.NoError(t, client.Start(startCtx))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		assert.NoError(t, client.Stop(stopCtx), "client must stop cleanly")
	})
	return client, db
}

func requireConnected(t *testing.T, client *Client) {
	t.Helper()
	require.Eventually(t, func() bool {
		st, err := client.Status()
		return err == nil && st.ManagementState.Connected && st.SignalState.Connected
	}, 10*time.Second, 100*time.Millisecond, "client must stay connected to management and signal")
}

func TestExtendAuthSessionSuccess(t *testing.T) {
	client, db := startExtendHarness(t)
	requireConnected(t, client)

	before := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, err := client.ExtendAuthSession(ctx, extendTestJWT)
	require.NoError(t, err)

	assert.False(t, deadline.IsZero(), "a successful extend returns a deadline")
	assert.True(t, deadline.After(before.Add(extendTestExpiry-time.Minute)) && !deadline.After(time.Now().Add(extendTestExpiry)),
		"deadline %s should be about %s after the extend", deadline, extendTestExpiry)
	assert.True(t, client.SessionDeadline().Equal(deadline), "SessionDeadline must follow the extend")

	id, err := client.Identity()
	require.NoError(t, err)
	pub, err := id.PublicKey()
	require.NoError(t, err)
	peer, err := db.GetPeerByPeerPubKey(t.Context(), store.LockingStrengthNone, pub)
	require.NoError(t, err)
	require.NotNil(t, peer.GetLastLogin(), "management must record the extend as a login")
	assert.True(t, peer.GetLastLogin().Add(extendTestExpiry).Equal(deadline), "the returned deadline is the stored last login plus the expiry")

	requireConnected(t, client)
}

func TestExtendAuthSessionRejected(t *testing.T) {
	client, _ := startExtendHarness(t)
	requireConnected(t, client)
	deadlineBefore := client.SessionDeadline()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, err := client.ExtendAuthSession(ctx, "not-a-jwt")
	require.Error(t, err)
	assert.True(t, deadline.IsZero(), "a rejected token returns no deadline")
	code, _ := AuthSessionErrorInfo(err)
	assert.Equal(t, codes.InvalidArgument.String(), code, "management rejects an unknown token as InvalidArgument")
	assert.NotContains(t, err.Error(), "not-a-jwt", "the token must not appear in errors")
	assert.True(t, client.SessionDeadline().Equal(deadlineBefore), "a rejected token must not change the deadline")

	requireConnected(t, client)
}
