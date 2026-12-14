package embed

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAuthSessionErrorInfo(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		code   codes.Code
		detail string
	}{
		{"status through wrapping", fmt.Errorf("extend auth session: %w", fmt.Errorf("extend auth session on management: %w", status.Error(codes.PermissionDenied, "user mismatch"))), codes.PermissionDenied, "user mismatch"},
		{"bare status", status.Error(codes.InvalidArgument, "jwt token is required"), codes.InvalidArgument, "jwt token is required"},
		{"not started", ErrClientNotStarted, codes.FailedPrecondition, ErrClientNotStarted.Error()},
		{"engine not started", fmt.Errorf("x: %w", ErrEngineNotStarted), codes.FailedPrecondition, "x: " + ErrEngineNotStarted.Error()},
		{"other error", errors.New("management client is not initialised"), codes.Internal, "management client is not initialised"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, detail := AuthSessionErrorInfo(tc.err)
			assert.Equal(t, tc.code.String(), code, "gRPC code name of the root cause")
			assert.Equal(t, tc.detail, detail, "message of the root cause without wrapping layers")
		})
	}
}

func TestExtendAuthSessionBeforeStart(t *testing.T) {
	id, err := GenerateIdentity()
	require.NoError(t, err)
	client, err := New(Options{Identity: &id, ManagementURL: "http://127.0.0.1:1"})
	require.NoError(t, err)

	assert.True(t, client.SessionDeadline().IsZero(), "no deadline before the client runs")

	_, err = client.ExtendAuthSession(t.Context(), "")
	code, _ := AuthSessionErrorInfo(err)
	assert.Equal(t, codes.InvalidArgument.String(), code, "an empty token is an argument error")

	_, err = client.ExtendAuthSession(t.Context(), "jwt")
	require.ErrorIs(t, err, ErrClientNotStarted)
}

func TestNormalizeDeadline(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC()
	assert.True(t, normalizeDeadline(time.Unix(0, 0).UTC()).IsZero(), "the epoch means no expiry")
	assert.True(t, normalizeDeadline(time.Time{}).IsZero(), "the zero time stays zero")
	assert.True(t, normalizeDeadline(future).Equal(future), "a real deadline is kept")
}
