package cloudsigma

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrResponseTooLarge reports that an HTTP response body was larger than the
// cap the package reads. It is returned (wrapped, naming the limit) instead of
// silently truncating the body, so callers can detect it with errors.Is.
var ErrResponseTooLarge = errors.New("cloudsigma: response body too large")

// ErrEmptyResponse reports a 2xx response without a body to a caller that
// asked for decoded JSON. Without it the untouched target would read as an
// empty list or a blank object. It says nothing about whether a write took
// effect.
var ErrEmptyResponse = errors.New("cloudsigma: empty response body")

// ErrOTPStateStorage reports that accepted-OTP coordination metadata could not
// be read or safely persisted. Authentication fails closed rather than risk a
// known OTP replay when local coordination is unavailable.
var ErrOTPStateStorage = errors.New("cloudsigma: accepted OTP state storage failed")

// readCapped reads at most limit bytes. When the body has more it returns
// ErrResponseTooLarge rather than a truncated slice, so an oversized response
// fails loudly instead of surfacing later as a confusing JSON syntax error.
func readCapped(body io.Reader, limit int64) ([]byte, error) {
	payload, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) > limit {
		return nil, fmt.Errorf("%w: limit is %d bytes", ErrResponseTooLarge, limit)
	}
	return payload, nil
}

// errLoginRedirect marks a handshake response that redirects to a login page:
// the server's other way to answer 401.
var errLoginRedirect = errors.New("cloudsigma: redirected to a login page")

// errNotImpersonating marks a readable profile that does not name the target.
var errNotImpersonating = errors.New("cloudsigma: session does not act as the impersonated user")

// unreadBody stands in for an error response's body that readCapped could not
// return. The status is already known, so it must not be lost with the body.
func unreadBody(err error, limit int64) string {
	if errors.Is(err, ErrResponseTooLarge) {
		return fmt.Sprintf("<response body exceeded %d bytes>", limit)
	}
	return fmt.Sprintf("<response body unreadable: %v>", err)
}

// APIError is returned for any non-2xx HTTP response, a redirect included, from
// the JSON client and from the login handshake. The status survives a body that
// could not be read; Body then says so. Callers branch on StatusCode via errors.As; Body
// carries the response text needed to distinguish e.g. a 403 hotplug-limit
// rejection from a plain permission denial.
type APIError struct {
	StatusCode int
	Body       string
	Method     string
	URL        string
}

// Error reports the status code and response body as "%d: %s".
func (e *APIError) Error() string {
	return fmt.Sprintf("%d: %s", e.StatusCode, e.Body)
}

// AuthStage identifies the step of authentication that failed.
type AuthStage string

const (
	AuthStageLogin           AuthStage = "login"
	AuthStageOTPVerification AuthStage = "otp_verification"
	AuthStageImpersonation   AuthStage = "impersonation"
	AuthStageSessionRecovery AuthStage = "session_recovery"
	AuthStageOTP             AuthStage = AuthStageOTPVerification
	AuthStageVerifyOTP       AuthStage = AuthStageOTPVerification
)

// AuthKind classifies an authentication failure without exposing response
// bodies or other credential material through the classification itself.
type AuthKind string

const (
	AuthKindRejectedCredentials   AuthKind = "rejected_credentials"
	AuthKindRejectedOTP           AuthKind = "rejected_otp"
	AuthKindPermissionDenied      AuthKind = "permission_denied"
	AuthKindRateLimited           AuthKind = "rate_limited"
	AuthKindPersistentSessionLoss AuthKind = "persistent_session_loss"
	AuthKindTransportFailure      AuthKind = "transport_failure"
	AuthKindStorageFailure        AuthKind = "storage_failure"

	// Compatibility aliases use the adjective-last names that read naturally
	// at call sites while retaining one wire value for each kind.
	AuthKindCredentialsRejected AuthKind = AuthKindRejectedCredentials
	AuthKindOTPRejected         AuthKind = AuthKindRejectedOTP
	AuthKindTransport           AuthKind = AuthKindTransportFailure
)

// AuthError reports a failure while establishing or recovering an
// authenticated session. Cause is retained for errors.As/errors.Is: callers
// can still inspect an underlying *APIError or context cancellation without
// requiring routine logs to print an unfiltered response body.
type AuthError struct {
	Stage      AuthStage
	Kind       AuthKind
	Cause      error
	RetryAfter time.Duration
}

// Error returns a bounded, body-free description suitable for routine logs.
// The underlying cause remains available through Unwrap.
func (e *AuthError) Error() string {
	if e == nil {
		return "cloudsigma authentication error"
	}
	message := fmt.Sprintf("cloudsigma authentication %s failed (%s)", e.Stage, e.Kind)
	if e.RetryAfter > 0 {
		message += fmt.Sprintf("; retry after %s", e.RetryAfter)
	}
	return message
}

// Unwrap exposes the underlying API or context error to errors.As/errors.Is.
func (e *AuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// authAPIError keeps Retry-After metadata attached to handshake failures
// without changing APIError's exported field layout. It unwraps to APIError,
// preserving errors.As compatibility for existing callers.
type authAPIError struct {
	*APIError
	retryAfter time.Duration
}

func (e *authAPIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.APIError
}

func classifyAuthError(stage AuthStage, err error) *AuthError {
	if err == nil {
		return nil
	}
	var existing *AuthError
	if errors.As(err, &existing) {
		return existing
	}

	kind := AuthKindTransportFailure
	if errors.Is(err, ErrOTPStateStorage) {
		kind = AuthKindStorageFailure
	} else if isRateLimited(err) {
		kind = AuthKindRateLimited
	} else {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			switch stage {
			case AuthStageLogin:
				switch apiErr.StatusCode {
				case http.StatusBadRequest, http.StatusUnauthorized:
					kind = AuthKindRejectedCredentials
				case http.StatusForbidden:
					kind = AuthKindPermissionDenied
				}
			case AuthStageOTPVerification:
				switch apiErr.StatusCode {
				case http.StatusBadRequest, http.StatusUnauthorized:
					kind = AuthKindRejectedOTP
				case http.StatusForbidden:
					kind = AuthKindPermissionDenied
				}
			case AuthStageImpersonation:
				if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden || errors.Is(err, errLoginRedirect) {
					kind = AuthKindPermissionDenied
				}
			case AuthStageSessionRecovery:
				if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden || (apiErr.StatusCode >= 300 && apiErr.StatusCode <= 399) {
					kind = AuthKindPersistentSessionLoss
				}
			}
			if apiErr.StatusCode >= 500 {
				kind = AuthKindTransportFailure
			}
		}
	}

	return &AuthError{
		Stage:      stage,
		Kind:       kind,
		Cause:      err,
		RetryAfter: authRetryAfter(err),
	}
}

func authRetryAfter(err error) time.Duration {
	var authErr *AuthError
	if errors.As(err, &authErr) && authErr.RetryAfter > 0 {
		return authErr.RetryAfter
	}
	var responseErr *authAPIError
	if errors.As(err, &responseErr) {
		if responseErr.retryAfter > 0 {
			return responseErr.retryAfter
		}
		// T-Cloud's lockout ("Too many failed authentication attempts. Please
		// wait a minute before trying again.") sends no Retry-After. Retrying
		// sooner only fails again inside the same window.
		if strings.Contains(strings.ToLower(responseErr.Body), "wait a minute") {
			return accountLockoutWait
		}
	}
	return 0
}

// accountLockoutWait outlasts T-Cloud's one-minute authentication lockout.
const accountLockoutWait = 61 * time.Second

// maxRetryAfter bounds every server-directed wait, in memory and persisted. It
// outlasts T-Cloud's one-minute lockout; a longer Retry-After would freeze the
// account, across restarts when a session cache is used.
const maxRetryAfter = 2 * time.Minute

// parseRetryAfter reads delta-seconds or an HTTP date, capped at maxRetryAfter.
// Missing, malformed, negative and past values are zero.
func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	// ParseInt saturates out-of-range values, which keeps their sign.
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		seconds = min(max(seconds, 0), int64(maxRetryAfter/time.Second))
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil {
		return 0
	}
	return min(max(when.Sub(now), 0), maxRetryAfter)
}
