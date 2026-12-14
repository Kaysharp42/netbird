package embed

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAuthSessionErrorInfo(t *testing.T) {
	for _, tc := range []struct {
		name         string
		err          error
		code, detail string
	}{
		{"status through wrapping", fmt.Errorf("extend auth session: %w", fmt.Errorf("extend auth session on management: %w", status.Error(codes.PermissionDenied, "user mismatch"))), "PermissionDenied", "user mismatch"},
		{"bare status", status.Error(codes.InvalidArgument, "jwt token is required"), "InvalidArgument", "jwt token is required"},
		{"not started", ErrClientNotStarted, "FailedPrecondition", ErrClientNotStarted.Error()},
		{"engine not started", fmt.Errorf("x: %w", ErrEngineNotStarted), "FailedPrecondition", "x: " + ErrEngineNotStarted.Error()},
		{"other error", errors.New("management client is not initialised"), "Internal", "management client is not initialised"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, detail := AuthSessionErrorInfo(tc.err)
			assert.Equal(t, tc.code, code)
			assert.Equal(t, tc.detail, detail)
		})
	}
}

func TestExtendAuthSessionBeforeStart(t *testing.T) {
	id, err := GenerateIdentity()
	require.NoError(t, err)
	client, err := New(Options{Identity: &id, ManagementURL: "http://127.0.0.1:1"})
	require.NoError(t, err)

	assert.True(t, client.SessionDeadline().IsZero())

	_, err = client.ExtendAuthSession(t.Context(), "")
	code, _ := AuthSessionErrorInfo(err)
	assert.Equal(t, "InvalidArgument", code)

	_, err = client.ExtendAuthSession(t.Context(), "jwt")
	require.ErrorIs(t, err, ErrClientNotStarted)
}
