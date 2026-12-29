# cloudsigma-go

Standalone, dependency-free Go package for the authentication leg of the
T-Mobile **T-Cloud** CloudSigma 2.0 API.

It implements the browser flow required by CloudSigma accounts that enforce
2FA (where HTTP Basic is rejected):

- `Login(ctx, baseURL, username, password, otpSecret, impersonate, userAgent)` —
  performs `login` + `verify_otp` and returns an `*http.Client` that carries the
  verified session cookie (and CSRF header).
- `New(ctx, Config)` — performs the same handshake under `ctx` and returns a
  `*Client` with typed JSON helpers (`Get`/`Post`/`Put`/`Delete`). Unlike
  `Login` it does **not** cache, so a long-running controller (CSI driver) gets
  its own session.
- `TOTP(secret, t)` — RFC 6238 TOTP codes for the `verify_otp` step.
- `Endpoint(baseURL, location)` — resolves the API host and path (no scheme),
  falling back to the `<location>.cloudsigma.com` endpoint.

The module uses only the Go standard library — there are no `require` entries.

An empty or malformed base32 OTP secret fails before any request is sent, so it does not
spend a login from the account's authentication budget.

## Install

```sh
go get github.com/ProRocketeers/cloudsigma-go
```

## Impersonation

With `Impersonate` set, the handshake ends with two more requests:

1. `GET impersonate/<uuid>/`. A 2xx is accepted, and so is a redirect within the
   API's own origin that does not lead to a login page (T-Cloud answers `302` to
   its web UI). The redirect target is never fetched.
2. `GET profile/`. The `uuid` it reports must equal `Impersonate`, ignoring case,
   so `Impersonate` must be the target user's UUID.

Anything else fails with an `*AuthError` of stage `impersonation`; a client is
never returned while it would act on the authenticating login's own account. A
refusal (`401`, `403` or a redirect to a login page) and a profile naming
another user have kind `permission_denied`.

A session taken from the session cache is confirmed with the same `profile/`
read before it is used:

- Confirmed: it is used without a login.
- Refused, or the answer is not the target's profile: a fresh login replaces it.
- No clear answer (transport error, timeout, `429` or `5xx`): the call fails with
  an `*AuthError` of stage `impersonation`. No login is spent and the cached
  session is kept for the next try. A `429` also holds back the account's next
  login for its `Retry-After`.

## Redirects

No request follows a redirect, neither in the handshake nor through `Client` or
the `*http.Client` from `Login` and `HTTPClient()`. Following one would turn a
redirected write into a `GET` that looks successful, or resend the password or
OTP to another host. `Client` methods return a 3xx as an `*APIError`; the
`*http.Client` returns the 3xx response itself. The exception is a malformed
`Location` header, which `net/http` rejects first with a `*url.Error`. A
redirect to a login page is session loss, as described below.

## Session refresh

Both `Login` and `New` attach a `RoundTripper` that detects a `401`, a login
redirect, and (when impersonating) the measured `403` response
`impersonation session has been closed`. On session loss it authenticates into
a fresh cookie jar, publishes the complete session only after OTP verification
and impersonation succeed, then replays the request at most once:

- The handshake is **single-flight**: N goroutines that hit a `401` at the same
  time trigger exactly one login; the rest wait and then retry.
- Request bodies are buffered, so a retried write sends byte-identical content.
- Only session loss is retried. A `5xx` is returned untouched so the caller can
  decide (the CSI driver maps it to `UNAVAILABLE` and lets the CO retry).
- Rate limits honor valid `Retry-After` seconds or HTTP dates, up to two
  minutes. A longer deadline persisted by an earlier version is shortened to two
  minutes when it is loaded. Without a `Retry-After`, retries use bounded
  exponential backoff with jitter. A cycle makes at most four handshakes;
  credentials rejected at login are not retried. An OTP
  rejection can wait for one new TOTP window, because rejection alone does not
  establish whether the code was replayed or the clocks differ.
- As soon as the server answers an OTP with a 2xx, even if the body then cannot
  be read, the SDK remembers the TOTP step against the normalized endpoint,
  authenticating username, and a one-way OTP-secret binding. A later necessary handshake for that account skips a known-spent
  step before sending the password-stage request. Valid cached sessions are
  still reused first. Independent clients in one process coordinate this state;
  with `SessionCacheDir`, it also survives restarts for processes sharing that
  private directory. Password rotation and impersonation-target changes do not
  reset it; rotating the OTP secret does. This is local coordination only, not a
  quota or a guarantee against use from another host/cache directory.
- A refresh cycle that ends in error is remembered for a 30s cooldown: further
  session-loss responses at the same generation fail fast with the remembered
  error instead of starting another full handshake cycle. A refresh that sees a
  newer generation (another goroutine already succeeded) still returns
  immediately.
- If session loss persists after replay, the SDK records an ineffective
  recovery cooldown. It returns an `*AuthError` with stage `session_recovery`
  and kind `persistent_session_loss`, wrapping the real `*APIError` for
  `errors.As` callers. Ordinary permission 403s, 5xx responses, transport
  timeouts, and ambiguous writes are not replayed by authentication code.
- Response bodies are capped at 8 MiB. An oversized body fails with
  `ErrResponseTooLarge` (test with `errors.Is`) rather than being silently
  truncated and mis-reported as a JSON error.
- The handshake runs on a bare client, so a login failure cannot recurse
  through the refreshing transport. `Client.Close` cancels an in-progress
  recovery; individual recovery attempts also have a deadline.

`Login` keeps its package-level cache keyed by credentials, so the muxed
Terraform provider still performs a single handshake across both servers; the
cache now also carries the refreshing transport, removing the previous "expired
session 401s until restart" behaviour.

`AuthError` reports the failing stage (`login`, `otp_verification`,
`impersonation`, or `session_recovery`), kind, wrapped cause, and server retry
timing. Its message omits credentials, cookies, OTP values, and server bodies;
`errors.As(err, &apiErr)` still exposes the underlying `APIError` when needed.
Accepted-OTP coordination failures are discoverable with
`errors.Is(err, ErrOTPStateStorage)`.
Set `Config.OnAuthEvent` before calling `New` to observe bounded handshake,
recovery, cooldown, rate-limit, and request-attempt events, including the
initial handshake. Each attempted login and OTP request emits one
`attempt_result` event with its stage, bounded reason/outcome, and HTTP status
(`0` when no response was obtained). A successful login-stage attempt is not a
fully authenticated session; use the handshake result for that distinction.
Preemptive waits and cache hits send no request and emit no attempt result.
Callbacks can run concurrently and should return quickly. Events contain no
endpoint, account identifier, credential, OTP, cookie, or response body.

## Optional local session cache

Set `Config.SessionCacheDir` (or `LoginOptions.SessionCacheDir` with
`LoginWithOptions`) to an absolute private directory to reuse a session across
short-lived local processes. Caching is disabled by default. The directory
must be owned by the current user with mode `0700`; entries and lock files use
`0600`. Unsafe permissions and symlinks return actionable errors. A corrupt
session entry is a cache miss: a fresh login replaces it. A corrupt
account-retry entry holds logins back for two minutes and is then ignored.
Entries contain bearer cookies, cookie scope and expiry, an identity
binding, generation, and retry timing. They never contain the password or TOTP
seed. Session cookies without server expiry get a local 30-minute upper bound;
revoked cookies still use normal recovery.

An account-level OS lock serializes authentication across impersonation
targets, and server retry deadlines apply to that account across targets.
Session cookies and ineffective-recovery cooldowns remain target-specific;
an unusable cached generation is invalidated until its cooldown expires.
Accepted OTP-step metadata is account-level and separate from bearer cookies.
Its OTP-specific data contains only the accepted TOTP step and a one-way
OTP-secret binding; a metadata read/write or validation error fails
authentication rather than silently allowing a known replay. No production
attempt quota is imposed.
Processes must share the same
local directory for this to coordinate them. It cannot prevent OTP collisions
with browsers, other hosts, or independently configured controllers. Controller
pods should leave caching disabled unless their storage and lifecycle have been
reviewed for that deployment.

## Usage

### Long-running controller (`New`)

```go
package main

import (
	"context"
	"errors"
	"net/http"

	csgo "github.com/ProRocketeers/cloudsigma-go"
)

type drive struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

func main() {
	ctx := context.Background()

	client, err := csgo.New(ctx, csgo.Config{
		BaseURL:   "prg1.t-cloud.eu/api/2.0/", // host + path, no scheme
		Username:  "user@example.com",
		Password:  "secret-password",
		OTPSecret: "GEZD GNBV GY3T QOJQ",
		UserAgent: "my-csi-driver/1.0",
		// Timeout defaults to 60s when zero.
	})
	if err != nil {
		panic(err)
	}

	var drives []drive
	if err := client.Get(ctx, "drives/", &drives); err != nil {
		var apiErr *csgo.APIError
		if errors.As(err, &apiErr) {
			switch apiErr.StatusCode {
			case http.StatusNotFound:
				// -> NOT_FOUND
			case http.StatusConflict:
				// -> ALREADY_EXISTS
			case http.StatusUnauthorized:
				// -> UNAUTHENTICATED
			}
		}
		panic(err)
	}

	// For the SDK or bespoke requests on the same session:
	_ = client.HTTPClient()
}
```

`APIError` carries `StatusCode`, `Body`, `Method` and `URL`, and renders as
`"%d: %s"` so existing string-matching continues to work. Branch on
`StatusCode` (and inspect `Body` when a status is overloaded, e.g. a `403`
hotplug-limit rejection vs. a permission denial). The status is kept when the
error body is too large or cannot be read; `Body` then says so.

A 2xx without a body returns `ErrEmptyResponse` (test with `errors.Is`) when the
caller passed a target to decode into, because the untouched target would read
as an empty list or a blank object. With a `nil` target it is a success. After a
write, the error does not say whether the write took effect.

`UserAgent` is sent with every request, including those made through
`HTTPClient()`, unless the request sets its own `User-Agent` header.

### Terraform provider (`Login`)

```go
package main

import (
	"context"

	csgo "github.com/ProRocketeers/cloudsigma-go"
)

func main() {
	ctx := context.Background()

	client, err := csgo.Login(
		ctx,
		"prg1.t-cloud.eu/api/2.0/", // baseURL: host + path, no scheme
		"user@example.com",         // username
		"secret-password",          // password
		"GEZD GNBV GY3T QOJQ",      // otpSecret: base32 TOTP secret
		"",                         // impersonate: UUID, or "" for none
		"my-app/1.0",               // userAgent
	)
	if err != nil {
		panic(err)
	}

	// client carries the verified session cookie and CSRF token, and refreshes
	// the session on expiry. The second call with the same credentials returns
	// this same cached client.
	_ = client
}
```

`Endpoint` can be used to compute the base URL for `Login` from a location:

```go
base := csgo.Endpoint("", "zrh") // "zrh.cloudsigma.com/api/2.0/"
```

## License

Mozilla Public License 2.0. The code is derived from
[`terraform-provider-cloudsigma`](https://github.com/ProRocketeers/terraform-provider-cloudsigma);
see [LICENSE](LICENSE).
