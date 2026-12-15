//go:build js

package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall/js"
	"testing"

	netbird "github.com/netbirdio/netbird/client/embed"
)

func newJSObject(fields map[string]any) js.Value {
	obj := js.Global().Get("Object").New()
	for k, v := range fields {
		obj.Set(k, v)
	}
	return obj
}

func identityObject(t *testing.T) (js.Value, netbird.Identity) {
	t.Helper()
	id, err := netbird.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return identityToJS(id), id
}

func TestParseIdentity(t *testing.T) {
	t.Run("absent is not an error", func(t *testing.T) {
		for _, v := range []js.Value{js.Undefined(), js.Null()} {
			id, err := parseIdentity(v)
			if err != nil || id != nil {
				t.Errorf("got %v, %v; want nil, nil", id, err)
			}
		}
	})

	t.Run("round trip", func(t *testing.T) {
		obj, want := identityObject(t)
		got, err := parseIdentity(obj)
		if err != nil {
			t.Fatalf("parse identity: %v", err)
		}
		if *got != want {
			t.Error("parsed identity differs from the exported one")
		}
		if err := got.Validate(); err != nil {
			t.Errorf("round-tripped identity invalid: %v", err)
		}
	})

	t.Run("malformed identities are rejected without echoing key material", func(t *testing.T) {
		const secret = "super-secret-key-material"
		for name, fields := range map[string]map[string]any{
			"unknown version": {"version": 2, "wireguardKey": secret, "authKey": secret, "sshKey": secret},
			"string version":  {"version": "1", "wireguardKey": secret, "authKey": secret, "sshKey": secret},
			"no version":      {"wireguardKey": secret, "authKey": secret, "sshKey": secret},
			"no wireguard":    {"version": 1, "authKey": secret, "sshKey": secret},
			"no auth":         {"version": 1, "wireguardKey": secret, "sshKey": secret},
			"no ssh":          {"version": 1, "wireguardKey": secret, "authKey": secret},
			"number key":      {"version": 1, "wireguardKey": 5, "authKey": secret, "sshKey": secret},
		} {
			_, err := parseIdentity(newJSObject(fields))
			if err == nil {
				t.Errorf("%s: expected an error", name)
				continue
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error leaks key material: %v", name, err)
			}
		}
		for _, v := range []js.Value{js.ValueOf("a string"), js.ValueOf(1), js.ValueOf(true)} {
			if _, err := parseIdentity(v); err == nil {
				t.Errorf("%v should be rejected", v)
			}
		}
	})
}

func TestParseClientOptionsIdentity(t *testing.T) {
	obj, want := identityObject(t)
	jsOptions := newJSObject(map[string]any{"identity": obj, "managementURL": "https://mgmt.example"})
	options, err := parseClientOptions(jsOptions)
	if err != nil {
		t.Fatalf("parse options: %v", err)
	}
	if options.Identity == nil || *options.Identity != want {
		t.Error("identity option was not carried through")
	}

	if _, err := parseClientOptions(newJSObject(map[string]any{"identity": newJSObject(map[string]any{"version": 9})})); err == nil {
		t.Error("an unknown identity version must be rejected")
	}

	options, err = parseClientOptions(js.Global().Get("Object").New())
	if err != nil || options.Identity != nil {
		t.Errorf("no identity option should leave Identity nil, got %v, %v", options.Identity, err)
	}
}

func TestParseProtectedEndpoints(t *testing.T) {
	for _, absent := range []any{nil, js.Undefined()} {
		obj := newJSObject(map[string]any{"protectedEndpoints": absent})
		if endpoints, err := parseProtectedEndpoints(obj); err != nil || endpoints != nil {
			t.Errorf("absent endpoints: %v, %v", endpoints, err)
		}
	}

	obj := newJSObject(map[string]any{"protectedEndpoints": []any{"https://idp.example/token", "https://login.idp.example/auth"}})
	endpoints, err := parseProtectedEndpoints(obj)
	if err != nil || len(endpoints) != 2 || endpoints[0] != "https://idp.example/token" {
		t.Errorf("endpoints = %v, %v", endpoints, err)
	}

	if endpoints, err := parseProtectedEndpoints(newJSObject(map[string]any{"protectedEndpoints": []any{}})); err != nil || len(endpoints) != 0 {
		t.Errorf("empty array: %v, %v", endpoints, err)
	}

	for name, value := range map[string]any{
		"not an array": "https://idp.example/token",
		"non-string":   []any{5},
		"empty item":   []any{""},
		"non-ascii":    []any{"https://idp.example/t\u00e9ken"},
		"control":      []any{"https://idp.example/\n"},
		"too long":     []any{strings.Repeat("a", maxProtectedEndpointLen+1)},
		"too many":     make([]any, maxProtectedEndpoints+1),
	} {
		if _, err := parseProtectedEndpoints(newJSObject(map[string]any{"protectedEndpoints": value})); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// A credential without a management URL would be sent to the built-in cloud default.
func TestParseClientOptionsRequiresManagementURL(t *testing.T) {
	obj, _ := identityObject(t)
	for name, fields := range map[string]map[string]any{
		"identity":       {"identity": obj},
		"jwt":            {"jwtToken": "token"},
		"identity empty": {"identity": obj, "managementURL": ""},
	} {
		if _, err := parseClientOptions(newJSObject(fields)); err == nil {
			t.Errorf("%s without managementURL must be rejected", name)
		}
	}
	// A setup key keeps its existing behavior.
	if _, err := parseClientOptions(newJSObject(map[string]any{"setupKey": "key"})); err != nil {
		t.Errorf("setupKey without managementURL should still parse: %v", err)
	}
	if _, err := parseClientOptions(newJSObject(map[string]any{"jwtToken": "token", "managementURL": "https://m"})); err != nil {
		t.Errorf("jwt with managementURL should parse: %v", err)
	}
}

func TestParseSSOFlowRequest(t *testing.T) {
	obj, id := identityObject(t)

	req, err := parseSSOFlowRequest([]js.Value{newJSObject(map[string]any{
		"managementURL": "https://mgmt.example", "identity": obj, "forceDevice": true, "sessionExtend": true,
	})})
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	if req.managementURL != "https://mgmt.example" || !req.forceDevice || !req.sessionExtend || req.identity == nil || *req.identity != id {
		t.Errorf("unexpected request: %+v", req)
	}

	req, err = parseSSOFlowRequest([]js.Value{newJSObject(map[string]any{"managementURL": "https://m", "forceDevice": false})})
	if err != nil || req.forceDevice || req.identity != nil {
		t.Errorf("false must stay false: %+v, %v", req, err)
	}

	// The retired alias must not switch the flow.
	req, err = parseSSOFlowRequest([]js.Value{newJSObject(map[string]any{"managementURL": "https://m", "preferDevice": true})})
	if err != nil || req.forceDevice {
		t.Errorf("preferDevice must be ignored: %+v, %v", req, err)
	}

	for name, args := range map[string][]js.Value{
		"no args":           nil,
		"not an object":     {js.ValueOf("https://m")},
		"no url":            {newJSObject(nil)},
		"empty url":         {newJSObject(map[string]any{"managementURL": ""})},
		"url not string":    {newJSObject(map[string]any{"managementURL": 5})},
		"bad bool":          {newJSObject(map[string]any{"managementURL": "https://m", "forceDevice": "yes"})},
		"bad identity":      {newJSObject(map[string]any{"managementURL": "https://m", "identity": newJSObject(nil)})},
		"bad sessionExtend": {newJSObject(map[string]any{"managementURL": "https://m", "sessionExtend": 1})},
	} {
		if _, err := parseSSOFlowRequest(args); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSSOFlowRejection(t *testing.T) {
	r := ssoFlowRejection(fmt.Errorf("wrapped: %w", &netbird.SSOFlowError{Code: netbird.SSOErrClientSecret, Err: netbird.ErrClientSecretNotSupported}))
	if got := r.Get("code").String(); got != "client_secret" {
		t.Errorf("code = %q, want client_secret", got)
	}
	if got := r.Get("message").String(); !strings.Contains(got, "client secret") {
		t.Errorf("message = %q", got)
	}

	r = ssoFlowRejection(errors.New("boom"))
	if got := r.Get("code").String(); got != "management_error" {
		t.Errorf("code = %q, want management_error", got)
	}
}

// TestParseClientOptionsBooleans covers the boolean options against the value
// kinds a JS caller can pass: js.Value.Bool panics on anything but a boolean,
// so a wrong type has to be rejected before it reaches the client.
func TestParseClientOptionsBooleans(t *testing.T) {
	t.Run("unset leaves the lazy override empty", func(t *testing.T) {
		options, err := parseClientOptions(js.Global().Get("Object").New())
		if err != nil {
			t.Fatalf("parse options: %v", err)
		}
		if options.LazyConnectionEnabled != nil {
			t.Errorf("lazy override should stay unset, got %v", *options.LazyConnectionEnabled)
		}
		if options.DisableIPv6 {
			t.Error("disableIPv6 should default to false")
		}
	})

	t.Run("null defers to the management flag", func(t *testing.T) {
		jsOptions := js.Global().Get("Object").New()
		jsOptions.Set("lazyConnectionEnabled", js.Null())
		options, err := parseClientOptions(jsOptions)
		if err != nil {
			t.Fatalf("parse options: %v", err)
		}
		if options.LazyConnectionEnabled != nil {
			t.Errorf("lazy override should stay unset, got %v", *options.LazyConnectionEnabled)
		}
	})

	t.Run("booleans are carried through", func(t *testing.T) {
		jsOptions := js.Global().Get("Object").New()
		jsOptions.Set("lazyConnectionEnabled", false)
		jsOptions.Set("disableIPv6", true)
		options, err := parseClientOptions(jsOptions)
		if err != nil {
			t.Fatalf("parse options: %v", err)
		}
		if options.LazyConnectionEnabled == nil || *options.LazyConnectionEnabled {
			t.Errorf("lazy override should be false, got %v", options.LazyConnectionEnabled)
		}
		if !options.DisableIPv6 {
			t.Error("disableIPv6 should be true")
		}
	})

	t.Run("a non-boolean is rejected", func(t *testing.T) {
		for _, value := range []any{"true", 1, js.Global().Get("Object").New()} {
			jsOptions := js.Global().Get("Object").New()
			jsOptions.Set("lazyConnectionEnabled", value)
			if _, err := parseClientOptions(jsOptions); err == nil {
				t.Errorf("value %v should be rejected", value)
			}
		}
	})
}
