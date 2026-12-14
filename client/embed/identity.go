package embed

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	gossh "golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/ssh"
)

// Identity holds the private keys that identify a peer across starts.
// Protect it like a credential: it can authorize login without a JWT.
type Identity struct {
	// WireGuardKey is the base64 WireGuard private key.
	WireGuardKey string
	// AuthKey is the base64 Ed25519 seed for Signal and Relay proofs.
	AuthKey string
	// SSHKey is the PEM-encoded private SSH key.
	SSHKey string
}

// GenerateIdentity creates a new peer identity without contacting management.
func GenerateIdentity() (Identity, error) {
	var config profilemanager.Config
	if _, err := config.EnsureIdentity(); err != nil {
		return Identity{}, fmt.Errorf("generate identity: %w", err)
	}
	return identityFromConfig(&config), nil
}

func identityFromConfig(config *profilemanager.Config) Identity {
	return Identity{WireGuardKey: config.PrivateKey, AuthKey: config.AuthKey, SSHKey: config.SSHKey}
}

// Identity returns the client's private keys for reuse on the next call to New.
func (c *Client) Identity() (Identity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.config == nil {
		return Identity{}, ErrConfigNotInitialized
	}
	return identityFromConfig(c.config), nil
}

// PublicKey returns the WireGuard public key that identifies the peer in management.
func (i Identity) PublicKey() (string, error) {
	key, err := wgtypes.ParseKey(i.WireGuardKey)
	if err != nil {
		return "", errors.New("WireGuardKey: expected a base64-encoded 32-byte key")
	}
	if key == (wgtypes.Key{}) {
		return "", errors.New("WireGuardKey: all-zero key")
	}
	return key.PublicKey().String(), nil
}

// Validate checks that all three private keys are present and usable.
func (i Identity) Validate() error {
	if _, err := i.PublicKey(); err != nil {
		return err
	}
	config := profilemanager.Config{AuthKey: i.AuthKey}
	key, err := config.AuthSigningKey()
	if err != nil {
		return fmt.Errorf("AuthKey: %w", err)
	}
	defer clear(key)
	if zeroSeed(key) {
		return errors.New("AuthKey: all-zero seed")
	}
	pem := []byte(i.SSHKey)
	defer clear(pem)
	// A zero Ed25519 seed still produces a valid, nonzero public key.
	raw, err := gossh.ParseRawPrivateKey(pem)
	if err != nil {
		return errors.New("SSHKey: invalid private key PEM")
	}
	if k, ok := raw.(*ed25519.PrivateKey); ok {
		raw = *k
	}
	if k, ok := raw.(ed25519.PrivateKey); ok {
		defer clear(k)
		if zeroSeed(k) {
			return errors.New("SSHKey: all-zero seed")
		}
	}
	if _, err := ssh.GeneratePublicKey(pem); err != nil {
		return errors.New("SSHKey: invalid private key PEM")
	}
	return nil
}

func zeroSeed(key ed25519.PrivateKey) bool {
	return [ed25519.SeedSize]byte(key) == [ed25519.SeedSize]byte{}
}
