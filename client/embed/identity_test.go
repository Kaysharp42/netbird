package embed

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInvalidIdentity(t *testing.T) {
	id, err := GenerateIdentity()
	require.NoError(t, err)
	require.NoError(t, id.Validate())
	zero := make([]byte, ed25519.SeedSize)
	zeroKey := base64.StdEncoding.EncodeToString(zero)
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(zero))
	require.NoError(t, err)
	zeroSSH := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	for _, tc := range []struct {
		name, field, value string
	}{
		{"missing wireguard", "WireGuardKey", ""},
		{"bad wireguard", "WireGuardKey", "bad-private-key"},
		{"zero wireguard", "WireGuardKey", zeroKey},
		{"missing auth", "AuthKey", ""},
		{"bad auth", "AuthKey", "bad-auth-key"},
		{"short auth", "AuthKey", "YWJj"},
		{"zero auth", "AuthKey", zeroKey},
		{"missing ssh", "SSHKey", ""},
		{"bad ssh", "SSHKey", "bad-private-pem"},
		{"zero ssh", "SSHKey", zeroSSH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := id
			switch tc.field {
			case "WireGuardKey":
				bad.WireGuardKey = tc.value
			case "AuthKey":
				bad.AuthKey = tc.value
			case "SSHKey":
				bad.SSHKey = tc.value
			}
			_, err := New(Options{Identity: &bad, JWTToken: "secret-token"})
			require.ErrorContains(t, err, "invalid identity: "+tc.field+":", "validation must identify the invalid field")
			for _, secret := range []string{bad.WireGuardKey, bad.AuthKey, bad.SSHKey, "secret-token"} {
				if secret != "" {
					assert.NotContains(t, err.Error(), secret, "validation must redact credentials")
				}
			}
		})
	}
}

func TestIdentityCredentials(t *testing.T) {
	id, err := GenerateIdentity()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "config.json")
	const (
		missing  = "one of SetupKey, JWTToken, PrivateKey, or Identity must be provided"
		conflict = "identity cannot be combined with PrivateKey or ConfigPath"
		multiple = "only one of SetupKey, JWTToken, or PrivateKey can be specified"
	)
	for _, tc := range []struct {
		name    string
		opts    Options
		wantErr string
	}{
		{"empty", Options{}, missing},
		{"identity and path", Options{Identity: &id, ConfigPath: path}, conflict},
		{"identity and private key", Options{Identity: &id, PrivateKey: id.WireGuardKey}, conflict},
		{"two credentials", Options{SetupKey: "setup", JWTToken: "jwt"}, multiple},
		{"identity and two credentials", Options{Identity: &id, SetupKey: "setup", JWTToken: "jwt"}, multiple},
		{"private key and jwt", Options{PrivateKey: id.WireGuardKey, JWTToken: "jwt"}, multiple},
		{"private key and setup", Options{PrivateKey: id.WireGuardKey, SetupKey: "setup"}, multiple},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.opts)
			assert.ErrorContains(t, err, tc.wantErr, "New must report the violated credential rule")
		})
	}
	assert.NoFileExists(t, path, "rejected config must not be written")
	client, err := New(Options{Identity: &id, JWTToken: "jwt"})
	require.NoError(t, err)
	got, err := client.Identity()
	require.NoError(t, err)
	assert.True(t, got == id, "JWT enrollment must retain all imported keys")
}
