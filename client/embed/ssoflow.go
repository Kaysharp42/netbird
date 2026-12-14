package embed

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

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
// A nil id uses a throwaway key: the key encrypts the exchange, and the flow validator
// may use it, so pass the real identity only if a peer-specific flow policy is needed.
// ctx bounds the connection attempt and the calls; management also caps each flow
// call at 2s and the server key fetch at 5s. Every error is an *SSOFlowError.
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
	if err := requireFields(
		flowField{"Client ID", flow.ClientID},
		flowField{"Token Endpoint", flow.TokenEndpoint},
		flowField{"Authorization Auth Endpoint", flow.AuthorizationEndpoint},
		flowField{"PKCE Auth Scopes", flow.Scope},
	); err != nil {
		return SSOFlow{}, err
	}
	if len(flow.RedirectURLs) == 0 {
		return SSOFlow{}, emptyFieldError("PKCE Redirect URLs")
	}
	if err := requireSecureEndpoints(
		flowField{"Authorization Auth Endpoint", flow.AuthorizationEndpoint},
		flowField{"Token Endpoint", flow.TokenEndpoint},
	); err != nil {
		return SSOFlow{}, err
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
	if err := requireFields(
		flowField{"Audience", flow.Audience},
		flowField{"Client ID", flow.ClientID},
		flowField{"Token Endpoint", flow.TokenEndpoint},
		flowField{"Device Auth Endpoint", flow.DeviceAuthEndpoint},
	); err != nil {
		return SSOFlow{}, err
	}
	if err := requireSecureEndpoints(
		flowField{"Device Auth Endpoint", flow.DeviceAuthEndpoint},
		flowField{"Token Endpoint", flow.TokenEndpoint},
	); err != nil {
		return SSOFlow{}, err
	}
	return flow, nil
}

type flowField struct{ name, value string }

// requireFields mirrors validatePKCEConfig and validateDeviceAuthConfig in
// client/internal/auth, which are unexported and also build the flow objects.
func requireFields(fields ...flowField) error {
	for _, f := range fields {
		if f.value == "" {
			return emptyFieldError(f.name)
		}
	}
	return nil
}

func emptyFieldError(name string) error {
	return ssoError(SSOErrInvalidConfig, fmt.Errorf(
		"invalid provider configuration received from management: %s value is empty. Contact your NetBird administrator", name))
}

// requireSecureEndpoints rejects endpoints the browser would send credentials to over
// plain HTTP. Only loopback hosts may use http, for local IdPs.
func requireSecureEndpoints(fields ...flowField) error {
	for _, f := range fields {
		u, err := url.Parse(f.value)
		if err != nil || u.Hostname() == "" || !(u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
			return ssoError(SSOErrInvalidConfig, fmt.Errorf(
				"invalid provider configuration received from management: %s must be an https URL. Contact your NetBird administrator", f.name))
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// errMsgNoMgmtConnection is the text of the plain error the management client returns
// when its connection is not ready (shared/management/client/grpc.go). The client
// exports no sentinel or readiness check, so the text is all there is to match.
const errMsgNoMgmtConnection = "no connection to management"

func isNotConfigured(err error) bool {
	s, ok := status.FromError(err)
	return ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented)
}

func classifyFlowError(err error) error {
	if isNotConfigured(err) {
		return ssoError(SSOErrNotConfigured, fmt.Errorf("management has no SSO flow configured: %w", err))
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		strings.Contains(err.Error(), errMsgNoMgmtConnection) {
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
