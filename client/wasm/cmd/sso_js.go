//go:build js

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"

	netbird "github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/wasm/internal/http"
)

const (
	identityVersion = 1
	// ssoFlowTimeout bounds the whole getSSOFlow call, including connecting.
	ssoFlowTimeout = 30 * time.Second
	// extendAuthSessionTimeout only bounds collecting system info; the management
	// call has its own fixed timeout and is not cancelled by it.
	extendAuthSessionTimeout = 30 * time.Second
)

// parseIdentity reads the versioned identity object. A missing value is not an
// error, but a malformed one is: a partial identity must never be silently
// replaced by generated keys. Errors name the field and never include its value.
func parseIdentity(v js.Value) (*netbird.Identity, error) {
	if v.IsNull() || v.IsUndefined() {
		return nil, nil
	}
	if v.Type() != js.TypeObject {
		return nil, errors.New("identity must be an object")
	}
	version := v.Get("version")
	if version.Type() != js.TypeNumber || version.Float() != identityVersion {
		return nil, fmt.Errorf("identity.version must be %d", identityVersion)
	}
	var fields [3]string
	for i, name := range []string{"wireguardKey", "authKey", "sshKey"} {
		f := v.Get(name)
		if f.Type() != js.TypeString {
			return nil, fmt.Errorf("identity.%s must be a string", name)
		}
		fields[i] = f.String()
	}
	return &netbird.Identity{WireGuardKey: fields[0], AuthKey: fields[1], SSHKey: fields[2]}, nil
}

func identityToJS(id netbird.Identity) js.Value {
	out := js.Global().Get("Object").New()
	out.Set("version", identityVersion)
	out.Set("wireguardKey", id.WireGuardKey)
	out.Set("authKey", id.AuthKey)
	out.Set("sshKey", id.SSHKey)
	return out
}

// createGenerateIdentityMethod returns netbirdGenerateIdentity(): Promise<NetBirdIdentity>.
func createGenerateIdentityMethod() js.Func {
	return js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return createPromise(func(resolve, reject js.Value) {
			id, err := netbird.GenerateIdentity()
			if err != nil {
				reject.Invoke(js.ValueOf(err.Error()))
				return
			}
			resolve.Invoke(identityToJS(id))
		})
	})
}

// createIdentityMethod returns client.identity(): Promise<NetBirdIdentity>, the keys
// the client logs in with. It must not block the JS event loop: Client.Identity takes
// the client lock, which Start and Stop hold during network I/O.
func createIdentityMethod(client *netbird.Client) js.Func {
	return js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return createPromise(func(resolve, reject js.Value) {
			id, err := client.Identity()
			if err != nil {
				reject.Invoke(js.ValueOf(err.Error()))
				return
			}
			resolve.Invoke(identityToJS(id))
		})
	})
}

// rejection builds the { code, message } object the JS API rejects with.
func rejection(code, message string) js.Value {
	out := js.Global().Get("Object").New()
	out.Set("code", code)
	out.Set("message", message)
	return out
}

type ssoFlowRequest struct {
	managementURL string
	identity      *netbird.Identity
	forceDevice   bool
	sessionExtend bool
}

// parseSSOFlowRequest reads getSSOFlow({ managementURL, identity?, forceDevice?, sessionExtend? }).
func parseSSOFlowRequest(args []js.Value) (ssoFlowRequest, error) {
	var req ssoFlowRequest
	if len(args) < 1 || args[0].Type() != js.TypeObject {
		return req, errors.New("options object required")
	}
	opts := args[0]

	url := opts.Get("managementURL")
	if url.Type() != js.TypeString || url.String() == "" {
		return req, errors.New("option managementURL must be a non-empty string")
	}
	req.managementURL = url.String()

	id, err := parseIdentity(opts.Get("identity"))
	if err != nil {
		return req, err
	}
	req.identity = id

	for _, opt := range []struct {
		name string
		dst  *bool
	}{
		{"forceDevice", &req.forceDevice},
		{"sessionExtend", &req.sessionExtend},
	} {
		b, err := boolOption(opts, opt.name)
		if err != nil {
			return req, err
		}
		if b != nil {
			*opt.dst = *b
		}
	}
	return req, nil
}

func ssoFlowRejection(err error) js.Value {
	var ssoErr *netbird.SSOFlowError
	if errors.As(err, &ssoErr) {
		return rejection(string(ssoErr.Code), ssoErr.Error())
	}
	return rejection(string(netbird.SSOErrManagement), err.Error())
}

// createGetSSOFlowMethod returns getSSOFlow(options): Promise<SSOFlow>. It rejects
// with { code, message }; see netbird.SSOFlowErrorCode for the codes.
func createGetSSOFlowMethod() js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		req, parseErr := parseSSOFlowRequest(args)
		return createPromise(func(resolve, reject js.Value) {
			if parseErr != nil {
				reject.Invoke(rejection(string(netbird.SSOErrInvalidArgument), parseErr.Error()))
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), ssoFlowTimeout)
			defer cancel()

			flow, err := netbird.GetSSOFlow(ctx, req.managementURL, req.identity, req.forceDevice, req.sessionExtend)
			if err != nil {
				reject.Invoke(ssoFlowRejection(err))
				return
			}
			http.RememberSSO(req.managementURL, flow)
			raw, err := json.Marshal(flow)
			if err != nil {
				reject.Invoke(rejection(string(netbird.SSOErrManagement), err.Error()))
				return
			}
			resolve.Invoke(js.Global().Get("JSON").Call("parse", string(raw)))
		})
	})
}

// deadlineToJS returns the deadline as an RFC 3339 UTC string, or null when unset.
func deadlineToJS(deadline time.Time) js.Value {
	if deadline.IsZero() {
		return js.Null()
	}
	return js.ValueOf(deadline.UTC().Format(time.RFC3339))
}

// createExtendAuthSessionMethod returns client.extendAuthSession(jwt):
// Promise<{ deadline: string | null }>. A rejection is { code, message } where code
// is the gRPC status code name of the root cause.
func createExtendAuthSessionMethod(client *netbird.Client) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		var jwt string
		validJWT := len(args) > 0 && args[0].Type() == js.TypeString
		if validJWT {
			jwt = args[0].String()
		}
		return createPromise(func(resolve, reject js.Value) {
			if !validJWT {
				reject.Invoke(rejection(codes.InvalidArgument.String(), "jwt parameter must be a string"))
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), extendAuthSessionTimeout)
			defer cancel()

			deadline, err := client.ExtendAuthSession(ctx, jwt)
			if err != nil {
				code, message := netbird.AuthSessionErrorInfo(err)
				log.Errorf("extend auth session failed: %s", code)
				reject.Invoke(rejection(code, message))
				return
			}
			out := js.Global().Get("Object").New()
			out.Set("deadline", deadlineToJS(deadline))
			resolve.Invoke(out)
		})
	})
}

// createSessionDeadlineMethod returns client.sessionDeadline(): the SSO session
// deadline as an RFC 3339 UTC string, or null when none is known. A past value
// means the session has expired.
func createSessionDeadlineMethod(client *netbird.Client) js.Func {
	return js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return deadlineToJS(client.SessionDeadline())
	})
}
