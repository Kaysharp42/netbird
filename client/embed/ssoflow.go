package embed

import (
	"context"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// SSOFlowKind is the OAuth grant a management server offers for SSO login.
type SSOFlowKind string

const (
	// SSOFlowPKCE is the authorization code grant with PKCE.
	SSOFlowPKCE SSOFlowKind = "pkce"
	// SSOFlowDevice is the device authorization grant.
	SSOFlowDevice SSOFlowKind = "device"
)

// SSOFlow is the provider config a public OAuth client needs. It never carries a client secret.
// Fields that do not apply to the flow kind are empty.
type SSOFlow struct {
	Kind                  SSOFlowKind `json:"kind"`
	ClientID              string      `json:"clientID"`
	Audience              string      `json:"audience"`
	Scope                 string      `json:"scope"`
	AuthorizationEndpoint string      `json:"authorizationEndpoint"`
	DeviceAuthEndpoint    string      `json:"deviceAuthEndpoint"`
	TokenEndpoint         string      `json:"tokenEndpoint"`
	RedirectURLs          []string    `json:"redirectURLs"`
	UseIDToken            bool        `json:"useIDToken"`
	DisablePromptLogin    bool        `json:"disablePromptLogin"`
	// LoginFlag selects the PKCE login prompt: 0 prompt=login, 1 max_age=0, 2 none.
	LoginFlag uint32 `json:"loginFlag"`
}

// SSOFlowErrorCode classifies a GetSSOFlow failure for callers that show it to a user.
type SSOFlowErrorCode string

const (
	// SSOErrClientSecret means management's flow config carries a client secret.
	SSOErrClientSecret SSOFlowErrorCode = "client_secret"
	// SSOErrNotConfigured means management offers neither a PKCE nor a device flow.
	SSOErrNotConfigured SSOFlowErrorCode = "not_configured"
	// SSOErrInvalidConfig means management's flow config is missing required values.
	SSOErrInvalidConfig SSOFlowErrorCode = "invalid_config"
	// SSOErrUnreachable means management could not be reached.
	SSOErrUnreachable SSOFlowErrorCode = "unreachable"
	// SSOErrManagement means management answered with an unexpected error.
	SSOErrManagement SSOFlowErrorCode = "management_error"
	// SSOErrInvalidArgument means the caller passed a bad management URL or identity.
	SSOErrInvalidArgument SSOFlowErrorCode = "invalid_argument"
)

// ErrClientSecretNotSupported is returned when management's flow config has a client secret.
var ErrClientSecretNotSupported = errors.New("sso flow requires a client secret, unsupported for public clients")

// SSOFlowError is the error type returned by GetSSOFlow.
type SSOFlowError struct {
	Code SSOFlowErrorCode
	Err  error
}

func (e *SSOFlowError) Error() string { return e.Err.Error() }

func (e *SSOFlowError) Unwrap() error { return e.Err }

func ssoError(code SSOFlowErrorCode, err error) error {
	return &SSOFlowError{Code: code, Err: err}
}

type ssoFlowSource interface {
	GetPKCEAuthorizationFlow(sessionExtend bool) (*mgmProto.PKCEAuthorizationFlow, error)
	GetDeviceAuthorizationFlow() (*mgmProto.DeviceAuthorizationFlow, error)
}

// GetSSOFlow asks management for the PKCE flow, falling back to the device flow on
// NotFound or Unimplemented, like auth.GetOAuthFlow. forceDevice skips PKCE.
// A nil id uses a throwaway key: management does not look the peer up for these calls.
// Every error is an *SSOFlowError.
func GetSSOFlow(ctx context.Context, managementURL string, id *Identity, forceDevice, sessionExtend bool) (SSOFlow, error) {
	if managementURL == "" {
		return SSOFlow{}, ssoError(SSOErrInvalidArgument, errors.New("management URL is required"))
	}
	if id != nil {
		if err := id.Validate(); err != nil {
			return SSOFlow{}, ssoError(SSOErrInvalidArgument, fmt.Errorf("invalid identity: %w", err))
		}
	}

	config, err := profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: managementURL})
	if err != nil {
		return SSOFlow{}, ssoError(SSOErrInvalidArgument, fmt.Errorf("management URL: %w", err))
	}
	privateKey := config.PrivateKey
	if id != nil {
		privateKey = id.WireGuardKey
	}
	key, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return SSOFlow{}, ssoError(SSOErrInvalidArgument, errors.New("invalid WireGuard key"))
	}

	mgmURL := config.ManagementURL
	client, err := mgm.NewClient(ctx, mgmURL.Host, key, mgmURL.Scheme == "https")
	if err != nil {
		return SSOFlow{}, ssoError(SSOErrUnreachable, fmt.Errorf("connect to management: %w", err))
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Debugf("close management client: %v", err)
		}
	}()

	return fetchSSOFlow(client, forceDevice, sessionExtend)
}

func fetchSSOFlow(src ssoFlowSource, forceDevice, sessionExtend bool) (SSOFlow, error) {
	if !forceDevice {
		pkce, err := src.GetPKCEAuthorizationFlow(sessionExtend)
		if err == nil {
			return pkceSSOFlow(pkce)
		}
		if !isNotConfigured(err) {
			return SSOFlow{}, classifyFlowError(err)
		}
	}

	device, err := src.GetDeviceAuthorizationFlow()
	if err != nil {
		return SSOFlow{}, classifyFlowError(err)
	}
	return deviceSSOFlow(device)
}

func pkceSSOFlow(f *mgmProto.PKCEAuthorizationFlow) (SSOFlow, error) {
	pc := f.GetProviderConfig()
	if pc.GetClientSecret() != "" { //nolint:staticcheck
		return SSOFlow{}, ssoError(SSOErrClientSecret, ErrClientSecretNotSupported)
	}

	flow := SSOFlow{
		Kind:                  SSOFlowPKCE,
		ClientID:              pc.GetClientID(),
		Audience:              pc.GetAudience(),
		Scope:                 pc.GetScope(),
		AuthorizationEndpoint: pc.GetAuthorizationEndpoint(),
		TokenEndpoint:         pc.GetTokenEndpoint(),
		RedirectURLs:          append([]string{}, pc.GetRedirectURLs()...),
		UseIDToken:            pc.GetUseIDToken(),
		DisablePromptLogin:    pc.GetDisablePromptLogin(),
		LoginFlag:             pc.GetLoginFlag(),
	}
	for _, field := range []struct{ name, value string }{
		{"Client ID", flow.ClientID},
		{"Token Endpoint", flow.TokenEndpoint},
		{"Authorization Auth Endpoint", flow.AuthorizationEndpoint},
		{"PKCE Auth Scopes", flow.Scope},
	} {
		if field.value == "" {
			return SSOFlow{}, emptyFieldError(field.name)
		}
	}
	if len(flow.RedirectURLs) == 0 {
		return SSOFlow{}, emptyFieldError("PKCE Redirect URLs")
	}
	return flow, nil
}

func deviceSSOFlow(f *mgmProto.DeviceAuthorizationFlow) (SSOFlow, error) {
	pc := f.GetProviderConfig()
	if pc.GetClientSecret() != "" { //nolint:staticcheck
		return SSOFlow{}, ssoError(SSOErrClientSecret, ErrClientSecretNotSupported)
	}

	flow := SSOFlow{
		Kind:               SSOFlowDevice,
		ClientID:           pc.GetClientID(),
		Audience:           pc.GetAudience(),
		Scope:              pc.GetScope(),
		DeviceAuthEndpoint: pc.GetDeviceAuthEndpoint(),
		TokenEndpoint:      pc.GetTokenEndpoint(),
		RedirectURLs:       []string{},
		UseIDToken:         pc.GetUseIDToken(),
	}
	// Older management versions send no scope.
	if flow.Scope == "" {
		flow.Scope = "openid"
	}
	for _, field := range []struct{ name, value string }{
		{"Audience", flow.Audience},
		{"Client ID", flow.ClientID},
		{"Token Endpoint", flow.TokenEndpoint},
		{"Device Auth Endpoint", flow.DeviceAuthEndpoint},
	} {
		if field.value == "" {
			return SSOFlow{}, emptyFieldError(field.name)
		}
	}
	return flow, nil
}

func emptyFieldError(name string) error {
	return ssoError(SSOErrInvalidConfig, fmt.Errorf(
		"invalid provider configuration received from management: %s value is empty. Contact your NetBird administrator", name))
}

func isNotConfigured(err error) bool {
	s, ok := status.FromError(err)
	return ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented)
}

func classifyFlowError(err error) error {
	if isNotConfigured(err) {
		return ssoError(SSOErrNotConfigured, fmt.Errorf("management has no SSO flow configured: %w", err))
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ssoError(SSOErrUnreachable, err)
	}
	if s, ok := status.FromError(err); ok {
		switch s.Code() {
		case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
			return ssoError(SSOErrUnreachable, err)
		}
	}
	return ssoError(SSOErrManagement, err)
}
