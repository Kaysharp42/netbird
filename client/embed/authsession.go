package embed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ExtendAuthSession sends a fresh SSO JWT to management to extend the peer's session
// and returns the new deadline, or the zero time when the peer is not eligible.
// The tunnel is left untouched. Errors carry management's gRPC status; see AuthSessionErrorInfo.
// ctx only covers collecting system info: the management call itself runs on the
// connection's own context under its fixed connect timeout, so cancelling ctx does not abort it.
func (c *Client) ExtendAuthSession(ctx context.Context, jwtToken string) (time.Time, error) {
	if jwtToken == "" {
		return time.Time{}, status.Error(codes.InvalidArgument, "jwt token is required")
	}
	engine, err := c.getEngine()
	if err != nil {
		return time.Time{}, err
	}
	deadline, err := engine.ExtendAuthSession(ctx, jwtToken)
	if err != nil {
		return time.Time{}, fmt.Errorf("extend auth session: %w", err)
	}
	return normalizeDeadline(deadline), nil
}

// normalizeDeadline maps the epoch, which management's explicit "no expiry" timestamp
// decodes to, onto the zero time so callers see one "no deadline" value.
func normalizeDeadline(deadline time.Time) time.Time {
	if deadline.Unix() == 0 {
		return time.Time{}
	}
	return deadline
}

// SessionDeadline returns the absolute SSO session deadline, or the zero time when
// none is known. A deadline in the past means the session has expired.
func (c *Client) SessionDeadline() time.Time {
	return c.recorder.GetSessionExpiresAt()
}

// AuthSessionErrorInfo reduces an ExtendAuthSession error to the gRPC code name and
// message of its root cause, so callers do not show wrapping layers.
// A client that is not running reports FailedPrecondition and any other
// non-gRPC error Internal, as the daemon does.
func AuthSessionErrorInfo(err error) (code, message string) {
	if errors.Is(err, ErrClientNotStarted) || errors.Is(err, ErrEngineNotStarted) {
		return codes.FailedPrecondition.String(), err.Error()
	}
	var innermost *status.Status
	for e := err; e != nil; e = errors.Unwrap(e) {
		if s, ok := status.FromError(e); ok {
			innermost = s
		}
	}
	if innermost == nil {
		return codes.Internal.String(), err.Error()
	}
	return innermost.Code().String(), innermost.Message()
}
