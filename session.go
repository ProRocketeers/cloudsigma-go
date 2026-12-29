package cloudsigma

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// loginResponseBytes caps handshake bodies. It stays much smaller than
// maxResponseBytes because the handshake only returns tiny JSON objects, but
// overflow is detected rather than silently truncated.
const loginResponseBytes = 1 << 16

// TOTP returns the RFC 6238 code for a base32 secret at time t.
func TOTP(secret string, t time.Time) (string, error) {
	key, err := otpKey(secret)
	if err != nil {
		return "", err
	}

	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, uint64(t.Unix())/30)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	sum := mac.Sum(nil)

	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000), nil
}

func otpKey(secret string) ([]byte, error) {
	// Authenticator apps display the secret in space-separated groups.
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalizeOTPSecret(secret))
	if err != nil {
		return nil, fmt.Errorf("otp_secret is not valid base32: %w", err)
	}
	return key, nil
}

var (
	sessionMu         sync.Mutex
	sessionCache      = map[[32]byte]*http.Client{}
	sessionCacheCalls = map[[32]byte]*sessionCacheCall{}
)

type sessionCacheCall struct {
	done            chan struct{}
	err             error
	ownerContextErr error
}

// Login performs the login + verify_otp handshake and returns an http.Client
// whose requests carry the verified session and transparently re-authenticate
// if the session expires. The client follows no redirect: a 3xx is returned as
// the response. baseURL is host and path without a scheme, e.g.
// "prg1.t-cloud.eu/api/2.0/". impersonate is the UUID of the user to act as, or
// empty for none.
//
// Sessions are cached per credential set. The provider is muxed, so both
// servers configure independently, and the API rejects a TOTP code that has
// already been spent - the second login would fail every time.
func Login(ctx context.Context, baseURL, username, password, otpSecret, impersonate, userAgent string) (*http.Client, error) {
	return LoginWithOptions(ctx, baseURL, username, password, otpSecret, impersonate, userAgent, LoginOptions{})
}

// LoginWithOptions performs the legacy login flow with optional SDK
// configuration. A non-nil OnAuthEvent handler receives events from this
// client, including its initial handshake. Configured clients are intentionally
// not placed in Login's package cache: the cache predates per-caller event
// handlers and must never silently suppress a requested callback.
func LoginWithOptions(ctx context.Context, baseURL, username, password, otpSecret, impersonate, userAgent string, options LoginOptions) (*http.Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	key := sha256.Sum256([]byte(strings.Join([]string{baseURL, username, password, otpSecret, impersonate}, "\x00")))

	cacheable := options.OnAuthEvent == nil && options.Timeout <= 0 && options.SessionCacheDir == ""
	var cacheCall *sessionCacheCall
	if cacheable {
		for {
			sessionMu.Lock()
			if cached := sessionCache[key]; cached != nil {
				sessionMu.Unlock()
				return cached, nil
			}
			if pending := sessionCacheCalls[key]; pending != nil {
				sessionMu.Unlock()
				select {
				case <-pending.done:
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					if pending.err != nil {
						if pending.ownerContextErr != nil && (errors.Is(pending.err, context.Canceled) || errors.Is(pending.err, context.DeadlineExceeded)) {
							// A canceled leader must not poison active callers that
							// were sharing its initialization.
							continue
						}
						return nil, pending.err
					}
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			cacheCall = &sessionCacheCall{done: make(chan struct{})}
			sessionCacheCalls[key] = cacheCall
			sessionMu.Unlock()
			break
		}
	}
	var cachedClient *http.Client
	var cacheCallErr error
	if cacheable {
		defer func() {
			sessionMu.Lock()
			if cachedClient != nil {
				sessionCache[key] = cachedClient
			}
			cacheCall.err = cacheCallErr
			cacheCall.ownerContextErr = ctx.Err()
			delete(sessionCacheCalls, key)
			close(cacheCall.done)
			sessionMu.Unlock()
		}()
	}

	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	auth, err := newAuthenticatorWithEvents(baseURL, username, password, otpSecret, impersonate, userAgent, timeout, options.OnAuthEvent)
	if err != nil {
		cacheCallErr = err
		return nil, err
	}
	refresher := newRefresher(auth)
	if err := refresher.configureStore(options.SessionCacheDir); err != nil {
		cacheCallErr = err
		return nil, err
	}
	if err := refresher.initialize(ctx); err != nil {
		cacheCallErr = err
		return nil, err
	}

	client := refresher.client()
	if cacheable {
		cachedClient = client
	}

	return client, nil
}

// authenticator owns one credential set, its cookie jar and the handshake that
// turns a username/password/TOTP triple into a session. It is deliberately
// transport-free: the handshake runs on a bare http.Client so a 401 during
// login can never re-enter the refreshing transport and recurse.
type authenticator struct {
	root     string
	origin   string
	apiURL   *url.URL
	jar      http.CookieJar
	timeout  time.Duration
	username string
	password string
	otp      string

	impersonate string
	userAgent   string

	sleep   func(context.Context, time.Duration) error
	now     func() time.Time
	onEvent AuthEventHandler

	beforeHandshake func(context.Context) error
	acceptOTPStep   func(int64) error
}

func newAuthenticator(baseURL, username, password, otpSecret, impersonate, userAgent string, timeout time.Duration) (*authenticator, error) {
	return newAuthenticatorWithEvents(baseURL, username, password, otpSecret, impersonate, userAgent, timeout, nil)
}

func newAuthenticatorWithEvents(baseURL, username, password, otpSecret, impersonate, userAgent string, timeout time.Duration, onEvent AuthEventHandler) (*authenticator, error) {
	root := baseURL
	if !strings.Contains(root, "://") {
		root = "https://" + strings.TrimSuffix(root, "/") + "/"
	}
	root = strings.TrimSuffix(root, "/") + "/"

	u, err := url.Parse(root)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL %q: %w", root, err)
	}
	origin := u.Scheme + "://" + u.Host

	// An unusable secret must not cost a password login, which counts against
	// the account's authentication budget.
	key, err := otpKey(otpSecret)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, errors.New("otp_secret is empty")
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	return &authenticator{
		root:        root,
		origin:      origin,
		apiURL:      u,
		jar:         jar,
		timeout:     timeout,
		username:    username,
		password:    password,
		otp:         otpSecret,
		impersonate: impersonate,
		userAgent:   userAgent,
		sleep:       realSleep,
		now:         time.Now,
		onEvent:     onEvent,
	}, nil
}

// noRedirects makes an http.Client return a 3xx instead of following it.
// Following turns a redirected PUT, POST or DELETE into a GET whose page reads
// as the write's success, and a 307/308 would resend the password or OTP to
// wherever the Location points.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// client returns a bare client, without session recovery, on jar.
func (a *authenticator) client(jar http.CookieJar) *http.Client {
	return &http.Client{Jar: jar, Timeout: a.timeout, CheckRedirect: noRedirects}
}

func (a *authenticator) handshake(ctx context.Context) error {
	a.emit(AuthEvent{
		Type:    AuthEventHandshakeStart,
		Stage:   AuthStageLogin,
		Reason:  authEventReasonInitial,
		Outcome: authEventOutcomeStarted,
	})
	if a.beforeHandshake != nil {
		if err := a.beforeHandshake(ctx); err != nil {
			return a.finishHandshake(AuthStageLogin, err)
		}
	}

	client := a.client(a.jar)

	body, _ := json.Marshal(map[string]string{"username": a.username, "password": a.password})
	if _, err := a.doJSON(ctx, client, http.MethodPost, a.root+"accounts/action/?do=login", body, nil, AuthStageLogin, 0); err != nil {
		return a.finishHandshake(AuthStageLogin, err)
	}

	verify := func() error {
		usedAt := a.now()
		otp, err := TOTP(a.otp, usedAt)
		if err != nil {
			return err
		}
		headers := map[string]string{"OTP": otp, "X-CSRFToken": csrf(a.jar, a.apiURL)}
		_, err = a.doJSON(ctx, client, http.MethodPost, a.root+"accounts/action/?do=verify_otp", []byte("{}"), headers, AuthStageOTPVerification, usedAt.Unix()/30)
		return err
	}

	err := verify()
	var failed *APIError
	if !isRateLimited(err) && errors.As(err, &failed) && failed.StatusCode == http.StatusUnauthorized {
		// Terraform runs a fresh provider process for the apply walk, so a
		// plan and an apply seconds apart present the same code twice and the
		// API rejects the second as a replay. The next window is a new code.
		//
		// ponytail: costs up to 30s per collision. If that grates, cache the
		// session cookie on disk instead of re-authenticating per process.
		if waitErr := a.waitForNextWindow(ctx); waitErr != nil {
			return a.finishHandshake(AuthStageOTPVerification, waitErr)
		}
		err = verify()
	}
	if err != nil {
		return a.finishHandshake(AuthStageOTPVerification, err)
	}

	if a.impersonate != "" {
		err := a.startImpersonation(ctx, client)
		if err == nil {
			err = a.confirmImpersonation(ctx, client)
		}
		return a.finishHandshake(AuthStageImpersonation, err)
	}

	return a.finishHandshake(AuthStageOTPVerification, nil)
}

// startImpersonation asks the server to act as the target user from here on. It
// is a GET that mutates the session, so it carries CSRF. T-Cloud answers 302 to
// its web UI, which is success and is not fetched; a redirect to a login page
// or to another origin is not.
func (a *authenticator) startImpersonation(ctx context.Context, client *http.Client) error {
	headers := map[string]string{"X-CSRFToken": csrf(a.jar, a.apiURL)}
	request, err := a.newRequest(ctx, http.MethodGet, a.root+"impersonate/"+a.impersonate+"/", nil, headers)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer closeBody(response)

	if response.StatusCode >= 200 && response.StatusCode <= 299 {
		return nil
	}
	if response.StatusCode < 300 || response.StatusCode > 399 {
		return a.responseError(response)
	}
	location, err := response.Location()
	switch {
	case err != nil:
		return fmt.Errorf("cloudsigma: impersonation redirect without a usable Location: %w", a.responseError(response))
	case !sameOrigin(location, a.apiURL):
		return fmt.Errorf("cloudsigma: impersonation redirected to another origin: %w", a.responseError(response))
	case isLoginRedirect(location.String()):
		return a.responseError(response)
	}
	return nil
}

// confirmImpersonation checks that the API itself reports the target as the
// session's user. Otherwise every request would silently act on the
// authenticating login's own account.
func (a *authenticator) confirmImpersonation(ctx context.Context, client *http.Client) error {
	request, err := a.newRequest(ctx, http.MethodGet, a.root+"profile/", nil, map[string]string{"Accept": "application/json"})
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer closeBody(response)

	if response.StatusCode < 200 || response.StatusCode > 299 {
		return a.responseError(response)
	}
	payload, err := readCapped(response.Body, loginResponseBytes)
	if err != nil {
		return fmt.Errorf("cloudsigma: read profile to confirm impersonation: %w", err)
	}
	var profile struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(payload, &profile); err != nil {
		return fmt.Errorf("%w: undecodable profile: %w", errNotImpersonating, err)
	}
	if profile.UUID == "" {
		return fmt.Errorf("%w: profile names no user", errNotImpersonating)
	}
	if !strings.EqualFold(profile.UUID, a.impersonate) {
		return &AuthError{
			Stage: AuthStageImpersonation,
			Kind:  AuthKindPermissionDenied,
			Cause: fmt.Errorf("%w: acts as %q, want %q", errNotImpersonating, profile.UUID, a.impersonate),
		}
	}
	return nil
}

func (a *authenticator) finishHandshake(stage AuthStage, err error) error {
	if err != nil {
		authErr := classifyAuthError(stage, err)
		a.emit(AuthEvent{
			Type:       AuthEventHandshakeResult,
			Stage:      authErr.Stage,
			Reason:     string(authErr.Kind),
			Outcome:    authEventOutcomeFailure,
			RetryAfter: authErr.RetryAfter,
		})
		return authErr
	}
	a.emit(AuthEvent{
		Type:    AuthEventHandshakeResult,
		Stage:   stage,
		Reason:  authEventReasonAuthentication,
		Outcome: authEventOutcomeSuccess,
	})
	return nil
}

func (a *authenticator) emit(event AuthEvent) {
	if a == nil || a.onEvent == nil {
		return
	}
	a.onEvent(event)
}

// waitForNextWindow blocks until the current TOTP code has expired.
func (a *authenticator) waitForNextWindow(ctx context.Context) error {
	next := time.Unix((a.now().Unix()/30+1)*30+1, 0)
	return a.sleep(ctx, next.Sub(a.now()))
}

func (a *authenticator) newRequest(ctx context.Context, method, url string, body []byte, headers map[string]string) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Referer", a.origin)
	request.Header.Set("User-Agent", a.userAgent)
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	return request, nil
}

func (a *authenticator) doJSON(ctx context.Context, client *http.Client, method, url string, body []byte, headers map[string]string, stage AuthStage, otpStep int64) ([]byte, error) {
	request, err := a.newRequest(ctx, method, url, body, headers)
	if err != nil {
		return nil, err
	}

	response, err := client.Do(request)
	if err != nil {
		status := 0
		if response != nil {
			status = response.StatusCode
			closeBody(response)
		}
		a.emitAttemptResult(stage, status, err)
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < 200 || response.StatusCode > 299 {
		apiErr := a.responseError(response)
		a.emitAttemptResult(stage, response.StatusCode, apiErr)
		return nil, apiErr
	}
	// The status alone spends the code, so record it before the body can fail.
	if stage == AuthStageOTPVerification && a.acceptOTPStep != nil {
		if err := a.acceptOTPStep(otpStep); err != nil {
			a.emitAttemptResult(stage, response.StatusCode, nil)
			return nil, err
		}
	}
	payload, err := readCapped(response.Body, loginResponseBytes)
	a.emitAttemptResult(stage, response.StatusCode, err)
	return payload, err
}

// responseError turns a refused handshake response into an error that keeps its
// status and Retry-After even when the body cannot be read. A redirect to a
// login page is errLoginRedirect too.
func (a *authenticator) responseError(response *http.Response) error {
	payload, err := readCapped(response.Body, loginResponseBytes)
	body := strings.TrimSpace(string(payload))
	if err != nil {
		body = unreadBody(err, loginResponseBytes)
	}
	refused := &authAPIError{
		APIError: &APIError{
			StatusCode: response.StatusCode,
			Body:       body,
			Method:     response.Request.Method,
			URL:        response.Request.URL.String(),
		},
		retryAfter: parseRetryAfter(response.Header.Get("Retry-After"), a.now()),
	}
	if response.StatusCode <= 399 && isLoginRedirect(response.Header.Get("Location")) {
		return fmt.Errorf("%w: %w", errLoginRedirect, refused)
	}
	return refused
}

func (a *authenticator) emitAttemptResult(stage AuthStage, status int, err error) {
	if err == nil {
		a.emit(AuthEvent{Type: AuthEventAttemptResult, Stage: stage, Reason: authEventReasonAuthentication, Outcome: authEventOutcomeSuccess, StatusCode: status})
		return
	}
	reason := "transport"
	if isRateLimited(err) {
		reason = authEventReasonRateLimit
	} else {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			switch apiErr.StatusCode {
			case http.StatusBadRequest, http.StatusUnauthorized:
				reason = "rejected"
			case http.StatusForbidden:
				reason = "permission_denied"
			default:
				if apiErr.StatusCode >= http.StatusInternalServerError {
					reason = "server_error"
				} else {
					reason = "http_error"
				}
			}
		}
	}
	a.emit(AuthEvent{Type: AuthEventAttemptResult, Stage: stage, Reason: reason, Outcome: authEventOutcomeFailure, StatusCode: status})
}

// refresher turns "the session is gone" into at most one in-flight login. The
// generation counter lets a request whose 401 raced with a completed refresh
// skip a redundant second login and retry against the new session instead.
type refresher struct {
	auth        *authenticator
	maxAttempts int
	baseDelay   time.Duration
	maxDelay    time.Duration
	cooldown    time.Duration
	jitter      func(time.Duration) time.Duration

	mu            sync.Mutex
	generation    uint64
	jar           http.CookieJar
	inFlight      chan struct{}
	lastErr       error
	lastFailureAt time.Time
	notBefore     time.Time
	lifetime      context.Context
	cancel        context.CancelFunc
	store         *FileSessionStore
	storeKey      SessionKey
}

func newRefresher(auth *authenticator) *refresher {
	lifetime, cancel := context.WithCancel(context.Background())
	return &refresher{
		auth:        auth,
		maxAttempts: 4,
		baseDelay:   time.Second,
		maxDelay:    10 * time.Second,
		cooldown:    30 * time.Second,
		jitter:      func(d time.Duration) time.Duration { return d - time.Duration(rand.Int63n(int64(d/4)+1)) },
		lifetime:    lifetime,
		cancel:      cancel,
	}
}

func (r *refresher) configureStore(dir string) error {
	if dir == "" {
		return nil
	}
	store, err := NewFileSessionStore(dir)
	if err != nil {
		return err
	}
	r.store = store
	r.storeKey = SessionKey{
		Endpoint:              r.auth.root,
		Username:              r.auth.username,
		Impersonate:           r.auth.impersonate,
		CredentialFingerprint: CredentialFingerprint(r.auth.root, r.auth.username, r.auth.password, r.auth.otp),
	}
	return nil
}

func (r *refresher) restoreRecord(record SessionRecord) (http.CookieJar, error) {
	jar := NewTrackedCookieJar(nil)
	jar.now = r.auth.now
	if err := jar.Restore(record.Cookies); err != nil {
		return nil, err
	}
	return jar, nil
}

func (r *refresher) saveRecord(ctx context.Context, jar http.CookieJar, generation uint64) error {
	tracked, ok := jar.(*TrackedCookieJar)
	if !ok {
		return errors.New("cloudsigma: session cookie tracking unavailable")
	}
	cookies, err := tracked.PersistentCookies(r.auth.now())
	if err != nil {
		return err
	}
	r.mu.Lock()
	notBefore := r.notBefore
	r.mu.Unlock()
	return r.store.Save(ctx, r.storeKey, SessionRecord{
		Version:               currentSessionStoreVersion,
		Endpoint:              r.storeKey.Endpoint,
		Username:              r.storeKey.Username,
		CredentialFingerprint: r.storeKey.CredentialFingerprint,
		Impersonate:           r.storeKey.Impersonate,
		Cookies:               cookies,
		Generation:            generation,
		RetryNotBefore:        notBefore,
	})
}

// saveRateLimit persists an account-wide server deadline even when the
// original caller stopped waiting for that deadline.
func (r *refresher) saveRateLimit() error {
	r.mu.Lock()
	notBefore := r.notBefore
	r.mu.Unlock()
	if r.store == nil || !notBefore.After(r.auth.now()) {
		return nil
	}
	persistCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return r.store.saveAccountRetry(persistCtx, r.storeKey, notBefore)
}

// stillValid spends one GET checking a restored session before any caller
// uses it. Without it a stale cache sends every parallel caller (Terraform
// refreshes dozens of resources at once) to the API with a dead cookie, and
// T-Cloud answers the login that follows that burst with 429 on every attempt.
// Transport errors count as valid: the refresh transport still recovers later.
//
// An impersonated session is used only once confirmed: one that fell back to
// the authenticating login looks healthy but reads and writes the wrong
// account. When the check has no clear result, stillValid returns an error. The
// session may be fine, so the caller must neither use it nor spend a login on
// replacing it.
func (r *refresher) stillValid(ctx context.Context, jar http.CookieJar) (bool, error) {
	client := r.auth.client(jar)
	if r.auth.impersonate != "" {
		err := r.auth.confirmImpersonation(ctx, client)
		if err == nil || impersonationLost(err) {
			return err == nil, nil
		}
		if isRateLimited(err) {
			r.noteRateLimit(err, 0)
			if saveErr := r.saveRateLimit(); saveErr != nil {
				return false, saveErr
			}
		}
		return false, classifyAuthError(AuthStageImpersonation, err)
	}
	request, err := r.auth.newRequest(ctx, http.MethodGet, r.auth.root+sessionProbePath, nil, nil)
	if err != nil {
		return true, nil
	}
	response, err := client.Do(request)
	if err != nil {
		return true, nil
	}
	defer closeBody(response)
	return !isSessionLoss(response), nil
}

// impersonationLost reports whether a confirmImpersonation error is the
// server's definite answer about the session, as opposed to a request that
// failed, was throttled or hit a server fault.
func impersonationLost(err error) bool {
	if errors.Is(err, errNotImpersonating) || errors.Is(err, ErrResponseTooLarge) {
		return true
	}
	var apiErr *APIError
	return errors.As(err, &apiErr) && !isRateLimited(err) &&
		apiErr.StatusCode < 500 && apiErr.StatusCode != http.StatusRequestTimeout
}

// sessionProbePath is a cheap authenticated read.
const sessionProbePath = "drives/?limit=1"

// sessionCacheMiss reports whether a Load error means there is no reusable
// session, so a fresh login replaces the entry. A corrupt entry is one: nobody
// else would ever repair it. Unsafe files and accepted-OTP state are not.
func sessionCacheMiss(err error) bool {
	return errors.Is(err, ErrSessionCacheNotFound) ||
		errors.Is(err, ErrSessionExpired) ||
		errors.Is(err, ErrSessionCacheCredentialMismatch) ||
		errors.Is(err, ErrSessionCacheCorrupt) ||
		errors.Is(err, ErrSessionCookieNoExpiry)
}

func (r *refresher) initialize(ctx context.Context) error {
	if r.store == nil {
		jar, err := r.login(ctx)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.jar = jar
		r.generation = 1
		r.mu.Unlock()
		return nil
	}
	lock, err := r.store.LockAccount(ctx, r.storeKey)
	if err != nil {
		return err
	}
	defer lock.Close()
	record, err := r.store.loadRetryBounded(ctx, r.storeKey)
	if err == nil && len(record.Cookies) > 0 {
		if jar, restoreErr := r.restoreRecord(record); restoreErr == nil {
			valid, err := r.stillValid(ctx, jar)
			if err != nil {
				return err
			}
			if valid {
				r.mu.Lock()
				r.jar = jar
				r.generation = record.Generation
				r.notBefore = record.RetryNotBefore
				r.mu.Unlock()
				return nil
			}
		}
		// The cached cookie died (typically overnight). Log in now, under the
		// account lock, as an uncached client would.
		record.Cookies = nil
	}
	if err != nil && !sessionCacheMiss(err) {
		return err
	}
	if remaining := record.RetryNotBefore.Sub(r.auth.now()); remaining > 0 {
		return &AuthError{Stage: AuthStageSessionRecovery, Kind: AuthKindPersistentSessionLoss, RetryAfter: remaining}
	}
	accountDeadline, err := r.store.loadAccountRetry(ctx, r.storeKey)
	if err != nil {
		return err
	}
	if remaining := accountDeadline.Sub(r.auth.now()); remaining > 0 {
		return &AuthError{Stage: AuthStageLogin, Kind: AuthKindRateLimited, RetryAfter: remaining}
	}
	jar, err := r.login(ctx)
	if err != nil {
		if saveErr := r.saveRateLimit(); saveErr != nil {
			return saveErr
		}
		return err
	}
	generation := record.Generation + 1
	if generation == 0 {
		generation = 1
	}
	if err := r.saveRecord(ctx, jar, generation); err != nil {
		return err
	}
	r.mu.Lock()
	r.jar = jar
	r.generation = generation
	r.mu.Unlock()
	return nil
}

// close stops an in-progress recovery. Callers may close a Client when it is
// no longer used; each recovery is also independently bounded by a deadline.
func (r *refresher) close() {
	if r.cancel != nil {
		r.cancel()
	}
}

func (r *refresher) snapshot() (uint64, http.CookieJar) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.generation, r.jar
}

func (r *refresher) currentGeneration() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.generation
}

// refresh re-authenticates once. seen is the generation the caller observed
// before sending its request; when it no longer matches, a concurrent refresh
// already fixed the session and the caller should just retry. Callers sharing
// the same generation block on a single handshake.
//
// A cycle that failed is remembered for cooldown: further refreshes at the same
// generation fail fast with the same error instead of starting another full
// handshake cycle. A newer generation always wins over the cooldown.
func (r *refresher) refresh(ctx context.Context, seen uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	if r.generation != seen {
		r.mu.Unlock()
		return nil
	}
	if r.inFlight != nil {
		done := r.inFlight
		r.mu.Unlock()
		select {
		case <-done:
			r.mu.Lock()
			err := r.lastErr
			r.mu.Unlock()
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if remaining := r.notBefore.Sub(r.auth.now()); remaining > 0 {
		err := r.lastErr
		r.mu.Unlock()
		if err == nil {
			err = &AuthError{Stage: AuthStageSessionRecovery, Kind: AuthKindRateLimited, RetryAfter: remaining}
		}
		return err
	}
	if r.lastErr != nil && !r.lastFailureAt.IsZero() &&
		r.auth.now().Sub(r.lastFailureAt) < r.cooldown {
		err := r.lastErr
		remaining := r.cooldown - r.auth.now().Sub(r.lastFailureAt)
		r.mu.Unlock()
		r.auth.emit(AuthEvent{
			Type:       AuthEventCooldown,
			Stage:      AuthStageSessionRecovery,
			Reason:     authEventReasonCooldown,
			Outcome:    authEventOutcomeSkipped,
			RetryAfter: remaining,
		})
		return err
	}
	done := make(chan struct{})
	r.inFlight = done
	r.mu.Unlock()
	// The client owns recovery. A canceled request leaves other waiters' shared
	// handshake intact; the deadline and Close bound its lifetime.
	go func() {
		limit := 2*r.auth.timeout + 35*time.Second
		if limit < 35*time.Second {
			limit = 35 * time.Second
		}
		lifetime := r.lifetime
		if lifetime == nil {
			lifetime = context.Background()
		}
		recoveryCtx, cancel := context.WithTimeout(lifetime, limit)
		defer cancel()
		jar, nextGeneration, err := r.recover(recoveryCtx, seen)
		r.mu.Lock()
		r.lastErr = err
		if err == nil {
			r.jar = jar
			r.generation = nextGeneration
			r.lastFailureAt = time.Time{}
			r.notBefore = time.Time{}
		} else {
			r.lastFailureAt = r.auth.now()
		}
		r.inFlight = nil
		close(done)
		r.mu.Unlock()
	}()
	select {
	case <-done:
		r.mu.Lock()
		err := r.lastErr
		r.mu.Unlock()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *refresher) recover(ctx context.Context, seen uint64) (http.CookieJar, uint64, error) {
	if r.store == nil {
		jar, err := r.login(ctx)
		return jar, seen + 1, err
	}
	lock, err := r.store.LockAccount(ctx, r.storeKey)
	if err != nil {
		return nil, 0, err
	}
	defer lock.Close()
	record, loadErr := r.store.loadRetryBounded(ctx, r.storeKey)
	if loadErr == nil && len(record.Cookies) > 0 && record.Generation > seen {
		// Another process logged in meanwhile. It may run an SDK that never
		// confirmed the impersonated user, so do that before adopting it.
		if jar, restoreErr := r.restoreRecord(record); restoreErr == nil {
			valid := true
			if r.auth.impersonate != "" {
				if valid, err = r.stillValid(ctx, jar); err != nil {
					return nil, 0, err
				}
			}
			if valid {
				return jar, record.Generation, nil
			}
		}
	}
	if loadErr != nil && !sessionCacheMiss(loadErr) {
		return nil, 0, loadErr
	}
	if remaining := record.RetryNotBefore.Sub(r.auth.now()); remaining > 0 {
		return nil, 0, &AuthError{Stage: AuthStageSessionRecovery, Kind: AuthKindPersistentSessionLoss, RetryAfter: remaining}
	}
	accountDeadline, err := r.store.loadAccountRetry(ctx, r.storeKey)
	if err != nil {
		return nil, 0, err
	}
	if remaining := accountDeadline.Sub(r.auth.now()); remaining > 0 {
		return nil, 0, &AuthError{Stage: AuthStageSessionRecovery, Kind: AuthKindRateLimited, RetryAfter: remaining}
	}
	jar, err := r.login(ctx)
	if err != nil {
		if saveErr := r.saveRateLimit(); saveErr != nil {
			return nil, 0, saveErr
		}
		return nil, 0, err
	}
	next := seen + 1
	if record.Generation >= next {
		next = record.Generation + 1
	}
	if err := r.saveRecord(ctx, jar, next); err != nil {
		return nil, 0, err
	}
	return jar, next, nil
}

// login retries only a rate-limited handshake, with bounded exponential
// backoff, and gives up after maxAttempts so a rejected credential fails fast
// instead of looping forever.
func (r *refresher) login(ctx context.Context) (http.CookieJar, error) {
	accountIdentity := otpAccountIdentity(r.auth.root, r.auth.username)
	release, err := acquireOTPAccount(ctx, accountIdentity)
	if err != nil {
		return nil, err
	}
	defer release()

	binding := otpSecretBinding(r.auth.otp)
	stateIdentity := otpStateIdentity(r.auth.root, r.auth.username, binding)
	for attempt := 0; attempt < r.maxAttempts; attempt++ {
		candidate := *r.auth
		tracked := NewTrackedCookieJar(nil)
		tracked.now = r.auth.now
		candidate.jar = tracked
		candidate.beforeHandshake = func(waitCtx context.Context) error {
			if err := contextErr(waitCtx); err != nil {
				return err
			}
			accepted, known := acceptedOTPStep(stateIdentity)
			if r.store != nil {
				storedStep, stored, err := r.store.loadAcceptedOTPStep(waitCtx, r.storeKey, binding)
				if err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						return err
					}
					return fmt.Errorf("%w: %w", ErrOTPStateStorage, err)
				}
				if stored && (!known || storedStep > accepted) {
					accepted, known = storedStep, true
					rememberAcceptedOTPStep(stateIdentity, storedStep)
				}
			}
			if known && r.auth.now().Unix()/30 <= accepted {
				return waitForAcceptedOTPStep(waitCtx, r.auth.now, r.auth.sleep, accepted)
			}
			return contextErr(waitCtx)
		}
		candidate.acceptOTPStep = func(step int64) error {
			// The server has accepted this code; retain the fact in-process even
			// when private-cache persistence fails.
			rememberAcceptedOTPStep(stateIdentity, step)
			if r.store != nil {
				if err := r.store.saveAcceptedOTPStep(ctx, r.storeKey, binding, step); err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						return err
					}
					return fmt.Errorf("%w: %w", ErrOTPStateStorage, err)
				}
			}
			return nil
		}
		err = candidate.handshake(ctx)
		if err == nil {
			r.mu.Lock()
			r.notBefore = time.Time{}
			r.mu.Unlock()
			return candidate.jar, nil
		}
		if isRateLimited(err) && attempt == r.maxAttempts-1 {
			r.noteRateLimit(err, attempt)
		}
		if !isRateLimited(err) || attempt == r.maxAttempts-1 {
			return nil, err
		}
		r.auth.emit(AuthEvent{
			Type:       AuthEventRateLimited,
			Stage:      authErrorStage(err, AuthStageSessionRecovery),
			Reason:     authEventReasonRateLimit,
			Outcome:    authEventOutcomeRetrying,
			RetryAfter: authRetryAfter(err),
		})
		notBefore, delay := r.noteRateLimit(err, attempt)
		if sleepErr := r.auth.sleep(ctx, delay); sleepErr != nil {
			return nil, &AuthError{Stage: authErrorStage(err, AuthStageLogin), Kind: AuthKindRateLimited, Cause: errors.Join(err, sleepErr), RetryAfter: delay}
		}
		// A test clock (or an interrupted sleep implementation) may not have
		// reached the deadline. Never spend another login before it has.
		if remaining := notBefore.Sub(r.auth.now()); remaining > 0 {
			return nil, &AuthError{Stage: authErrorStage(err, AuthStageLogin), Kind: AuthKindRateLimited, Cause: err, RetryAfter: remaining}
		}
	}
	return nil, err
}

// noteRateLimit records when the server allows the next login: after the wait it
// asked for, else after the attempt's backoff.
func (r *refresher) noteRateLimit(err error, attempt int) (notBefore time.Time, delay time.Duration) {
	delay = authRetryAfter(err)
	if delay <= 0 {
		delay = r.backoff(attempt)
	}
	notBefore = r.auth.now().Add(delay)
	r.mu.Lock()
	r.notBefore = notBefore
	r.mu.Unlock()
	return notBefore, delay
}

func (r *refresher) backoff(attempt int) time.Duration {
	delay := r.baseDelay << attempt
	if delay <= 0 || delay > r.maxDelay {
		delay = r.maxDelay
	}
	if r.jitter != nil {
		delay = r.jitter(delay)
	}
	return delay
}

// client returns the recovering client callers use, on the current session.
func (r *refresher) client() *http.Client {
	_, jar := r.snapshot()
	return &http.Client{Jar: jar, Timeout: r.auth.timeout, Transport: r.transport(), CheckRedirect: noRedirects}
}

func (r *refresher) transport() http.RoundTripper {
	return &refreshTransport{
		base:            http.DefaultTransport,
		auth:            r.auth,
		refresh:         r.refresh,
		snapshot:        r.snapshot,
		origin:          r.auth.origin,
		impersonate:     r.auth.impersonate != "",
		noteIneffective: r.noteIneffective,
		onEvent:         r.auth.onEvent,
	}
}

func (r *refresher) noteIneffective(ctx context.Context, generation uint64, failure error) error {
	r.mu.Lock()
	if r.generation != generation || r.inFlight != nil {
		r.mu.Unlock()
		return nil
	}
	// Reserve this generation before taking the account lock. A newer local
	// recovery must wait until the marker has either been published or skipped.
	done := make(chan struct{})
	r.inFlight = done
	r.mu.Unlock()
	result := make(chan error, 1)
	go func() { result <- r.persistIneffective(generation, failure, done) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *refresher) persistIneffective(generation uint64, failure error, done chan struct{}) (result error) {
	now := r.auth.now()
	deadline := now.Add(r.cooldown)
	applyCooldown := true
	defer func() {
		r.mu.Lock()
		if applyCooldown {
			r.lastErr = failure
			r.lastFailureAt = now
			r.notBefore = deadline
		} else {
			r.lastErr = result
		}
		r.inFlight = nil
		close(done)
		r.mu.Unlock()
	}()
	if r.store != nil {
		// Persistence has its own deadline: cancellation or Close must not
		// leave a failed generation reusable by the next process.
		ctx, cancel := context.WithTimeout(context.Background(), r.auth.timeout+35*time.Second)
		defer cancel()
		lock, err := r.store.LockAccount(ctx, r.storeKey)
		if err != nil {
			applyCooldown = false
			return err
		}
		defer lock.Close()
		record, err := r.store.Load(ctx, r.storeKey)
		if sessionCacheMiss(err) {
			return nil
		}
		if err != nil {
			applyCooldown = false
			return err
		}
		// A different process may have published a newer session while this
		// replay was in flight. Never invalidate or cool down that generation.
		if record.Generation != generation {
			applyCooldown = false
			return nil
		}
		record.Cookies = nil
		record.RetryNotBefore = deadline
		if err := r.store.Save(ctx, r.storeKey, record); err != nil {
			applyCooldown = false
			return err
		}
	}
	return nil
}

// refreshTransport watches for session loss, re-logs-in through the shared
// single-flight refresher, and replays the buffered body exactly once. It never
// touches non-session failures, so a 5xx passes through for the caller (CSI)
// to retry.
type refreshTransport struct {
	base            http.RoundTripper
	auth            *authenticator
	refresh         func(context.Context, uint64) error
	snapshot        func() (uint64, http.CookieJar)
	origin          string
	impersonate     bool
	noteIneffective func(context.Context, uint64, error) error
	onEvent         AuthEventHandler
}

func (t *refreshTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := bufferBody(request)
	if err != nil {
		return nil, err
	}

	generation, jar := t.snapshot()
	response, err := t.attempt(request, body, jar)
	if err != nil || !isSessionLossFor(response, t.impersonate) {
		return response, err
	}

	reason := sessionLossReason(response)
	closeBody(response)
	t.emit(AuthEvent{
		Type:    AuthEventRecovery,
		Stage:   AuthStageSessionRecovery,
		Reason:  reason,
		Outcome: authEventOutcomeStarted,
	})
	if err := t.refresh(request.Context(), generation); err != nil {
		t.emit(AuthEvent{
			Type:    AuthEventRecovery,
			Stage:   AuthStageSessionRecovery,
			Reason:  reason,
			Outcome: authEventOutcomeFailure,
		})
		return nil, err
	}
	t.emit(AuthEvent{
		Type:    AuthEventRecovery,
		Stage:   AuthStageSessionRecovery,
		Reason:  reason,
		Outcome: authEventOutcomeSuccess,
	})

	replayGeneration, jar := t.snapshot()
	retried, err := t.attempt(request, body, jar)
	if err != nil {
		return nil, err
	}
	if isSessionLossFor(retried, t.impersonate) {
		// Session loss survived the single retry. Return a typed error rather
		// than the response: for a login redirect the http.Client would
		// otherwise follow the Location and fetch the login page.
		authErr := classifyAuthError(AuthStageSessionRecovery, sessionLossError(request, retried))
		if t.noteIneffective != nil {
			if err := t.noteIneffective(request.Context(), replayGeneration, authErr); err != nil {
				return nil, err
			}
		}
		return nil, authErr
	}
	return retried, nil
}

func (t *refreshTransport) emit(event AuthEvent) {
	if t == nil || t.onEvent == nil {
		return
	}
	t.onEvent(event)
}

func (t *refreshTransport) attempt(request *http.Request, body []byte, jar http.CookieJar) (*http.Response, error) {
	clone := request.Clone(request.Context())
	if body != nil {
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
	}
	clone.Header.Del("Authorization")
	clone.Header.Set("Referer", t.origin)
	if _, explicit := clone.Header["User-Agent"]; !explicit && t.auth.userAgent != "" {
		clone.Header.Set("User-Agent", t.auth.userAgent)
	}
	// http.Client's exposed initial jar may have added old cookies. Always use
	// the jar captured with this session generation.
	clone.Header.Del("Cookie")
	if jar != nil {
		for _, cookie := range jar.Cookies(clone.URL) {
			clone.AddCookie(cookie)
		}
		if token := csrf(jar, clone.URL); token != "" {
			clone.Header.Set("X-CSRFToken", token)
		} else {
			clone.Header.Del("X-CSRFToken")
		}
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(clone)
	if err == nil && resp != nil && jar != nil {
		jar.SetCookies(clone.URL, resp.Cookies())
	}
	return resp, err
}

func bufferBody(request *http.Request) ([]byte, error) {
	if request.Body == nil || request.Body == http.NoBody {
		return nil, nil
	}
	payload, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	_ = request.Body.Close()
	request.Body = io.NopCloser(bytes.NewReader(payload))
	return payload, nil
}

func closeBody(response *http.Response) {
	_ = drainBody(response)
}

// drainBody consumes and closes a response body and returns what it read.
func drainBody(response *http.Response) []byte {
	if response == nil || response.Body == nil {
		return nil
	}
	payload, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	_ = response.Body.Close()
	return payload
}

// sessionLossError turns a persistent session-loss response into an APIError
// carrying the real status, body, method and URL.
func sessionLossError(request *http.Request, response *http.Response) error {
	payload := drainBody(response)
	return &APIError{
		StatusCode: response.StatusCode,
		Body:       strings.TrimSpace(string(payload)),
		Method:     request.Method,
		URL:        request.URL.String(),
	}
}

func authErrorStage(err error, fallback AuthStage) AuthStage {
	var authErr *AuthError
	if errors.As(err, &authErr) && authErr.Stage != "" {
		return authErr.Stage
	}
	return fallback
}

func sessionLossReason(response *http.Response) string {
	if response != nil && response.StatusCode >= 300 && response.StatusCode <= 399 {
		return authEventReasonLoginRedirect
	}
	return authEventReasonSessionLoss
}

// isSessionLoss reports whether a response means the session is no longer
// valid: an explicit 401, or the login-page redirect the API uses for an
// unauthenticated session. It is checked in RoundTrip, before the client's
// redirect policy can follow that redirect.
func isSessionLoss(response *http.Response) bool {
	return isSessionLossFor(response, false)
}

const impersonationSessionClosed = "impersonation session has been closed"

// isSessionLossFor peeks at most 4 KiB of a 403 and restores the consumed
// bytes, so unrelated permission responses remain intact for API callers.
func isSessionLossFor(response *http.Response, impersonate bool) bool {
	if response == nil {
		return false
	}
	if response.StatusCode == http.StatusUnauthorized {
		return true
	}
	if response.StatusCode == http.StatusForbidden && impersonate && response.Body != nil {
		prefix, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		response.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(prefix), response.Body), response.Body}
		return strings.Contains(strings.ToLower(string(prefix)), impersonationSessionClosed)
	}
	if response.StatusCode < 300 || response.StatusCode > 399 {
		return false
	}
	return isLoginRedirect(response.Header.Get("Location"))
}

// isLoginRedirect reports whether a Location header targets a login path. It
// matches whole path segments, so a legitimate "/api/2.0/login_history/" is not
// mistaken for session loss. Relative and absolute locations both parse.
func isLoginRedirect(location string) bool {
	if location == "" {
		return false
	}
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if strings.EqualFold(segment, "login") {
			return true
		}
	}
	return false
}

// sameOrigin compares scheme, host and port; case and a spelled-out default
// port do not matter.
func sameOrigin(a, b *url.URL) bool {
	return normalizedAuthEndpoint(a.Scheme+"://"+a.Host) == normalizedAuthEndpoint(b.Scheme+"://"+b.Host)
}

func isRateLimited(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	if apiErr.StatusCode == http.StatusTooManyRequests {
		return true
	}
	body := strings.ToLower(apiErr.Body)
	return strings.Contains(body, "too many") ||
		strings.Contains(body, "wait a minute") ||
		strings.Contains(body, "rate limit")
}

func csrf(jar http.CookieJar, u *url.URL) string {
	for _, cookie := range jar.Cookies(u) {
		if cookie.Name == "csrftoken" {
			return cookie.Value
		}
	}
	return ""
}

func realSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
