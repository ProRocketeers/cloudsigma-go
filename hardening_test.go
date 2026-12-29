package cloudsigma

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testTarget    = "3F2504E0-4F89-41D3-9A0C-0305E82C3301"
	testBareLogin = "11111111-1111-4111-8111-111111111111"
	testAgent     = "cloudsigma-go-test/1.0"
)

// scriptedAPI answers a working login, OTP check, impersonation and profile.
// Login N sets the session cookie session-N; impersonating replaces it with
// target-N, and only that one's profile is the target's.
// A handler set for a step ("login", "verify_otp", or the path below
// /api/2.0/) replaces its answer; paths outside the API are answered 404. Every
// request is recorded.
type scriptedAPI struct {
	*httptest.Server
	user string

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	requests map[string][]*http.Request
}

func newScriptedAPI(t *testing.T) *scriptedAPI {
	t.Helper()
	s := &scriptedAPI{
		user:     fmt.Sprintf("test-%d@example.test", testAccountCounter.Add(1)),
		requests: map[string][]*http.Request{},
	}
	s.handlers = map[string]http.HandlerFunc{
		"login": func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: fmt.Sprintf("session-%d", s.count("login")), Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "csrf", Path: "/"})
			_, _ = io.WriteString(w, `{}`)
		},
		"verify_otp":                      answer(http.StatusOK, `{}`),
		"impersonate/" + testTarget + "/": s.impersonating(redirectTo(http.StatusFound, "/ui/5.0/profile")),
		"profile/": func(w http.ResponseWriter, r *http.Request) {
			uuid := testBareLogin
			if strings.HasPrefix(sessionOf(r), "target-") {
				uuid = strings.ToLower(testTarget)
			}
			_, _ = fmt.Fprintf(w, `{"uuid":%q}`, uuid)
		},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step := r.URL.Query().Get("do")
		if step == "" {
			step = strings.TrimPrefix(r.URL.Path, "/api/2.0/")
		}
		s.mu.Lock()
		s.requests[step] = append(s.requests[step], r)
		handler := s.handlers[step]
		s.mu.Unlock()
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *scriptedAPI) handle(step string, handler http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[step] = handler
}

func (s *scriptedAPI) count(step string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests[step])
}

func (s *scriptedAPI) config() Config {
	// Another client on the same account waits for the next OTP step: give it
	// another username, or newTestClientWithFastClock.
	return Config{BaseURL: s.URL + "/api/2.0/", Username: s.user, Password: "secret-password", OTPSecret: testOTPSecret, UserAgent: testAgent}
}

func (s *scriptedAPI) impersonated() Config {
	cfg := s.config()
	cfg.Impersonate = testTarget
	return cfg
}

// expireSession makes one API read answer 401 until the next login.
func (s *scriptedAPI) expireSession(path string) {
	logins := s.count("login")
	s.handle(path, func(w http.ResponseWriter, _ *http.Request) {
		if s.count("login") == logins {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	})
}

// impersonating rotates the session cookie on handler's own response.
func (s *scriptedAPI) impersonating(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: fmt.Sprintf("target-%d", s.count("login")), Path: "/"})
		handler(w, r)
	}
}

func sessionOf(r *http.Request) string {
	cookie, err := r.Cookie("sessionid")
	if err != nil {
		return ""
	}
	return cookie.Value
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func redirectTo(status int, location string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<html>moved</html>")
	}
}

// truncated promises a longer body than it sends, so reading it fails.
func truncated(status int, header http.Header) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for name, values := range header {
			w.Header()[name] = values
		}
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"par`)
	}
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeCorruptEntry(t *testing.T, store *FileSessionStore, key SessionKey) {
	t.Helper()
	path, err := store.entryPath(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(context.Background(), key); !errors.Is(err, ErrSessionCacheCorrupt) {
		t.Fatalf("Load = %v, want ErrSessionCacheCorrupt", err)
	}
}

func TestImpersonationRedirectIsAcceptedButNeverFetched(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"T-Cloud web UI": redirectTo(http.StatusFound, "/ui/5.0/profile"),
		"absolute":       nil, // needs the server URL, set below
		"plain 200":      answer(http.StatusOK, `{}`),
	} {
		t.Run(name, func(t *testing.T) {
			s := newScriptedAPI(t)
			if handler == nil {
				handler = redirectTo(http.StatusSeeOther, strings.ToUpper(s.URL[:7])+s.URL[7:]+"/ui/5.0/profile")
			}
			s.handle("impersonate/"+testTarget+"/", s.impersonating(handler))
			// Following it would fail the login: over the handshake's read cap.
			s.handle("/ui/5.0/profile", answer(http.StatusOK, strings.Repeat("x", loginResponseBytes+1)))
			client, err := New(context.Background(), s.impersonated())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer client.Close()
			if got := s.count("/ui/5.0/profile"); got != 0 {
				t.Errorf("web UI fetched %d times, want never", got)
			}
			if got := s.count("profile/"); got != 1 {
				t.Errorf("profile reads = %d, want 1", got)
			}
		})
	}
}

func TestImpersonationFailsUnlessConfirmed(t *testing.T) {
	const impersonate, profile = "impersonate/" + testTarget + "/", "profile/"
	for _, tc := range []struct {
		name    string
		step    string
		handler http.HandlerFunc
		status  int // of the wrapped APIError, 0 for none
		kind    AuthKind
	}{
		{"login redirect", impersonate, redirectTo(302, "/accounts/login/?next=/ui/"), 302, AuthKindPermissionDenied},
		{"other origin", impersonate, redirectTo(302, "http://other.example.test/ui/5.0/profile"), 302, AuthKindTransportFailure},
		{"other port", impersonate, redirectTo(302, "http://127.0.0.1:1/ui/5.0/profile"), 302, AuthKindTransportFailure},
		{"protocol-relative host", impersonate, redirectTo(302, "//other.example.test/ui/5.0/profile"), 302, AuthKindTransportFailure},
		{"no Location", impersonate, redirectTo(302, ""), 302, AuthKindTransportFailure},
		{"malformed Location", impersonate, redirectTo(302, "http://[::1"), 0, AuthKindTransportFailure},
		{"impersonation refused", impersonate, answer(403, "no"), 403, AuthKindPermissionDenied},
		{"impersonation unavailable", impersonate, answer(503, "down"), 503, AuthKindTransportFailure},
		{"impersonation refused, broken body", impersonate, truncated(403, nil), 403, AuthKindPermissionDenied},
		{"bare login", profile, answer(200, `{"uuid":"`+testBareLogin+`"}`), 0, AuthKindPermissionDenied},
		{"empty uuid", profile, answer(200, `{"uuid":""}`), 0, AuthKindTransportFailure},
		{"no uuid", profile, answer(200, `{}`), 0, AuthKindTransportFailure},
		{"empty body", profile, answer(200, ""), 0, AuthKindTransportFailure},
		{"HTML", profile, answer(200, "<html>login</html>"), 0, AuthKindTransportFailure},
		{"oversized", profile, answer(200, strings.Repeat(" ", loginResponseBytes)+`{"uuid":"`+testTarget+`"}`), 0, AuthKindTransportFailure},
		{"broken body", profile, truncated(200, nil), 0, AuthKindTransportFailure},
		{"401", profile, answer(401, ""), 401, AuthKindPermissionDenied},
		{"403", profile, answer(403, ""), 403, AuthKindPermissionDenied},
		{"500", profile, answer(500, ""), 500, AuthKindTransportFailure},
		{"302", profile, redirectTo(302, "/ui/5.0/profile"), 302, AuthKindTransportFailure},
		{"302 to login", profile, redirectTo(302, "/accounts/login/"), 302, AuthKindPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newScriptedAPI(t)
			s.handle(tc.step, tc.handler)
			page := answer(200, `{"uuid":"`+testTarget+`"}`)
			s.handle("/ui/5.0/profile", page)
			s.handle("/accounts/login/", page)

			client, err := New(context.Background(), s.impersonated())
			var authErr *AuthError
			if client != nil || !errors.As(err, &authErr) || authErr.Stage != AuthStageImpersonation || authErr.Kind != tc.kind {
				t.Fatalf("New = %v, %v, want a %s failure of kind %s", client, err, AuthStageImpersonation, tc.kind)
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) != (tc.status != 0) || (apiErr != nil && apiErr.StatusCode != tc.status) {
				t.Errorf("cause = %v, want status %d", authErr.Cause, tc.status)
			}
			if strings.Contains(err.Error(), testBareLogin) {
				t.Errorf("error %q names an account", err)
			}
			if s.count("/ui/5.0/profile")+s.count("/accounts/login/") != 0 {
				t.Error("a redirect was followed")
			}
			if tc.step == impersonate && s.count(profile) != 0 {
				t.Error("profile was read after a failed impersonation")
			}
		})
	}
}

func TestImpersonationRejectsSchemeDowngrade(t *testing.T) {
	s := newScriptedAPI(t)
	secure := httptest.NewTLSServer(s.Config.Handler)
	defer secure.Close()
	// Same host and port, so that only the scheme differs.
	s.handle("impersonate/"+testTarget+"/", redirectTo(302, "http://"+strings.TrimPrefix(secure.URL, "https://")+"/ui/5.0/profile"))

	auth, err := newAuthenticator(secure.URL+"/api/2.0/", s.user, "pass", testOTPSecret, testTarget, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client := secure.Client()
	client.CheckRedirect = noRedirects
	err = auth.startImpersonation(context.Background(), client)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 302 || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("downgraded redirect = %v, want it refused", err)
	}
}

// profileChecks are the profile/ answers for a session the SDK did not
// establish itself, and what must become of that session.
var profileChecks = []struct {
	name    string
	answer  http.HandlerFunc
	relogin bool
	kind    AuthKind // of the error, empty when the client recovers
}{
	{"target", answer(200, `{"uuid":"`+testTarget+`"}`), false, ""},
	{"bare login", answer(200, `{"uuid":"`+testBareLogin+`"}`), true, ""},
	{"no uuid", answer(200, `{}`), true, ""},
	{"HTML", answer(200, "<html></html>"), true, ""},
	{"oversized page", answer(200, strings.Repeat("x", loginResponseBytes+1)), true, ""},
	{"401", answer(401, ""), true, ""},
	{"impersonation closed", answer(403, impersonationSessionClosed), true, ""},
	{"403", answer(403, "no"), true, ""},
	{"404", answer(404, ""), true, ""},
	{"redirect", redirectTo(302, "/ui/5.0/profile"), true, ""},
	{"login redirect", redirectTo(302, "/accounts/login/"), true, ""},
	{"no answer", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false, AuthKindTransportFailure},
	{"malformed Location", redirectTo(302, "http://[::1"), false, AuthKindTransportFailure},
	{"broken body", truncated(200, nil), false, AuthKindTransportFailure},
	{"408", answer(408, ""), false, AuthKindTransportFailure},
	{"500", answer(500, ""), false, AuthKindTransportFailure},
	{"503", answer(503, ""), false, AuthKindTransportFailure},
	{"429", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(http.StatusTooManyRequests)
	}, false, AuthKindRateLimited},
}

// checkUnconfirmed checks that a profile/ answer without a clear result failed
// the caller, and that a rate limit now holds back the account's next login.
func checkUnconfirmed(t *testing.T, err error, kind AuthKind, r *refresher) {
	t.Helper()
	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.Stage != AuthStageImpersonation || authErr.Kind != kind {
		t.Errorf("error = %v, want an %s failure of kind %s", err, AuthStageImpersonation, kind)
	}
	deadline, err := r.store.loadAccountRetry(context.Background(), r.storeKey)
	if err != nil {
		t.Fatal(err)
	}
	if ahead := time.Until(deadline); (ahead > time.Minute) != (kind == AuthKindRateLimited) || ahead > maxRetryAfter {
		t.Errorf("persisted login deadline = %s ahead after a %s failure", ahead, kind)
	}
}

func TestCachedImpersonatedSessionIsConfirmed(t *testing.T) {
	ctx := context.Background()
	for _, tc := range profileChecks {
		t.Run(tc.name, func(t *testing.T) {
			s := newScriptedAPI(t)
			cfg := s.impersonated()
			cfg.SessionCacheDir = privateDir(t)
			first, err := New(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			first.Close()
			healthy := s.handlers["profile/"]
			s.handle("profile/", func(w http.ResponseWriter, r *http.Request) {
				if sessionOf(r) == "target-1" {
					tc.answer(w, r)
					return
				}
				healthy(w, r)
			})

			second, err := newTestClientWithFastClock(ctx, cfg)
			if tc.kind != "" {
				if second != nil {
					t.Fatal("New returned a client on an unconfirmed session")
				}
				checkUnconfirmed(t, err, tc.kind, first.refresher)
				// The entry was kept: once the API answers again it is used.
				s.handle("profile/", healthy)
				second, err = newTestClientWithFastClock(ctx, cfg)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			want := 1
			if tc.relogin {
				want = 2
			}
			if got := s.count("login"); got != want {
				t.Errorf("logins = %d, want %d", got, want)
			}
			if got := s.count("drives/"); got != 0 {
				t.Errorf("drives/ probes = %d, want none for an impersonated session", got)
			}
		})
	}
}

func TestCanceledCheckOfCachedImpersonatedSession(t *testing.T) {
	s := newScriptedAPI(t)
	cfg := s.impersonated()
	cfg.SessionCacheDir = privateDir(t)
	first, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.handle("profile/", func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	client, err := New(ctx, cfg)
	if client != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("New = %v, %v, want the cancellation", client, err)
	}
	if got := s.count("login"); got != 1 {
		t.Errorf("logins = %d, want no new one", got)
	}
}

// A session another process published is adopted without a login, so it must be
// confirmed like a cached one at startup, before the write is replayed on it.
func TestRecoveryConfirmsSessionFromAnotherProcess(t *testing.T) {
	ctx := context.Background()
	for _, tc := range profileChecks {
		t.Run(tc.name, func(t *testing.T) {
			s := newScriptedAPI(t)
			cfg := s.impersonated()
			cfg.SessionCacheDir = privateDir(t)
			client, err := newTestClientWithFastClock(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			r := client.refresher
			record, err := r.store.Load(ctx, r.storeKey)
			if err != nil {
				t.Fatal(err)
			}
			for i := range record.Cookies {
				if record.Cookies[i].Name == "sessionid" {
					record.Cookies[i].Value = "other-process"
				}
			}
			record.Generation++
			if err := r.store.Save(ctx, r.storeKey, record); err != nil {
				t.Fatal(err)
			}
			healthy := s.handlers["profile/"]
			s.handle("profile/", func(w http.ResponseWriter, r *http.Request) {
				if sessionOf(r) == "other-process" {
					tc.answer(w, r)
					return
				}
				healthy(w, r)
			})
			s.handle("protected/", func(w http.ResponseWriter, r *http.Request) {
				if sessionOf(r) == "target-1" {
					w.WriteHeader(http.StatusUnauthorized)
				}
			})

			err = client.Put(ctx, "protected/", map[string]any{}, nil)
			logins, writes := 1, 2
			switch {
			case tc.kind != "":
				checkUnconfirmed(t, err, tc.kind, r)
				writes = 1
				kept, loadErr := r.store.Load(ctx, r.storeKey)
				if loadErr != nil || kept.Generation != record.Generation || len(kept.Cookies) != len(record.Cookies) {
					t.Errorf("entry = %#v, %v, want it kept", kept, loadErr)
				}
			case err != nil:
				t.Fatal(err)
			case tc.relogin:
				logins = 2
			}
			if got := s.count("login"); got != logins {
				t.Errorf("logins = %d, want %d", got, logins)
			}
			if got := s.count("protected/"); got != writes {
				t.Errorf("writes sent = %d, want %d", got, writes)
			}
		})
	}
}

var redirectStatuses = []int{301, 302, 303, 307, 308}

func TestHandshakeNeverFollowsRedirects(t *testing.T) {
	for _, step := range []string{"login", "verify_otp"} {
		for _, status := range redirectStatuses {
			t.Run(fmt.Sprintf("%s %d", step, status), func(t *testing.T) {
				var leaked []string
				var mu sync.Mutex
				target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					defer mu.Unlock()
					leaked = append(leaked, fmt.Sprintf("%s %s otp=%q body=%q", r.Method, r.URL, r.Header.Get("OTP"), body))
				}))
				defer target.Close()
				s := newScriptedAPI(t)
				s.handle(step, redirectTo(status, target.URL+"/collect"))

				_, err := New(context.Background(), s.config())
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != status {
					t.Errorf("New = %v, want an APIError with status %d", err, status)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(leaked) != 0 {
					t.Errorf("redirect target received %q", leaked)
				}
			})
		}
	}
}

func TestAPIRequestsNeverFollowRedirects(t *testing.T) {
	ctx := context.Background()
	s := newScriptedAPI(t)
	client, err := New(ctx, s.config())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	loggedIn, err := LoginWithOptions(ctx, s.URL+"/api/2.0/", "other-"+s.user, "secret-password", testOTPSecret, "", testAgent, LoginOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.handle("/elsewhere", answer(200, `{"uuid":"wrong"}`))
	body := map[string]any{"name": "drive"}
	for _, status := range redirectStatuses {
		s.handle("moved/", redirectTo(status, "/elsewhere"))
		for method, call := range map[string]func(out any) error{
			http.MethodGet:    func(out any) error { return client.Get(ctx, "moved/", out) },
			http.MethodPost:   func(out any) error { return client.Post(ctx, "moved/", body, out) },
			http.MethodPut:    func(out any) error { return client.Put(ctx, "moved/", body, out) },
			http.MethodDelete: func(out any) error { return client.Delete(ctx, "moved/", out) },
		} {
			var out map[string]any
			var apiErr *APIError
			if err := call(&out); !errors.As(err, &apiErr) || apiErr.StatusCode != status || apiErr.Method != method {
				t.Errorf("%s answered %d = %v, want an APIError with that status", method, status, err)
			}
			if out != nil {
				t.Errorf("%s answered %d decoded %v", method, status, out)
			}
			for name, httpClient := range map[string]*http.Client{"HTTPClient": client.HTTPClient(), "Login": loggedIn} {
				request, err := http.NewRequest(method, s.URL+"/api/2.0/moved/", strings.NewReader(`{}`))
				if err != nil {
					t.Fatal(err)
				}
				response, err := httpClient.Do(request)
				if err != nil {
					t.Fatalf("%s %s: %v", name, method, err)
				}
				_ = response.Body.Close()
				if response.StatusCode != status {
					t.Errorf("%s %s status = %d, want %d", name, method, response.StatusCode, status)
				}
			}
		}
	}
	if got := s.count("/elsewhere"); got != 0 {
		t.Errorf("redirect target received %d requests, want none", got)
	}
	if got := s.count("login"); got != 2 {
		t.Errorf("logins = %d, want one per client: a plain redirect is not session loss", got)
	}
}

func TestOversizedRetryAfterIsCapped(t *testing.T) {
	s := newScriptedAPI(t)
	s.handle("login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	auth, err := newAuthenticator(s.URL+"/api/2.0/", s.user, "pass", testOTPSecret, "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	auth.sleep = func(_ context.Context, delay time.Duration) error {
		slept = append(slept, delay)
		return context.Canceled
	}
	r := newRefresher(auth)
	defer r.close()
	if err := r.configureStore(privateDir(t)); err != nil {
		t.Fatal(err)
	}
	err = r.initialize(context.Background())
	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.Kind != AuthKindRateLimited || authErr.RetryAfter != maxRetryAfter {
		t.Fatalf("initialize = %v, want rate limited for %s", err, maxRetryAfter)
	}
	if len(slept) != 1 || slept[0] != maxRetryAfter {
		t.Errorf("sleeps = %v, want one of %s", slept, maxRetryAfter)
	}
	deadline, err := r.store.loadAccountRetry(context.Background(), r.storeKey)
	if err != nil || deadline.IsZero() || deadline.After(time.Now().Add(maxRetryAfter)) {
		t.Errorf("persisted deadline = %s, %v, want at most %s ahead", deadline, err, maxRetryAfter)
	}
}

// An earlier SDK persisted whatever the server sent, and a corrupt entry holds
// no deadline at all. The bound must be written back: applied only on load, it
// would stay two minutes ahead for good.
func TestPersistedRetryDeadlineAlwaysExpires(t *testing.T) {
	for _, tc := range []struct {
		name string
		save func(t *testing.T, r *refresher, now time.Time)
	}{
		{"account", func(t *testing.T, r *refresher, now time.Time) {
			if err := r.store.Save(context.Background(), accountRetryKey(r.storeKey), SessionRecord{RetryNotBefore: now.Add(24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}},
		{"account, legacy key", func(t *testing.T, r *refresher, now time.Time) {
			if err := r.store.Save(context.Background(), legacyAccountRetryKey(r.storeKey), SessionRecord{RetryNotBefore: now.Add(24 * time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}},
		{"session", func(t *testing.T, r *refresher, now time.Time) {
			if err := r.store.Save(context.Background(), r.storeKey, SessionRecord{RetryNotBefore: now.Add(24 * time.Hour), Generation: 4}); err != nil {
				t.Fatal(err)
			}
		}},
		{"corrupt account entry", func(t *testing.T, r *refresher, _ time.Time) {
			writeCorruptEntry(t, r.store, accountRetryKey(r.storeKey))
		}},
		{"corrupt account entry, legacy key", func(t *testing.T, r *refresher, _ time.Time) {
			writeCorruptEntry(t, r.store, legacyAccountRetryKey(r.storeKey))
		}},
		{"expired session", func(t *testing.T, r *refresher, now time.Time) {
			at := r.store.Now
			r.store.Now = func() time.Time { return now.Add(-time.Hour) }
			defer func() { r.store.Now = at }()
			if err := r.store.Save(context.Background(), r.storeKey, SessionRecord{
				RetryNotBefore: now.Add(24 * time.Hour),
				Generation:     4,
				Cookies:        []SessionCookie{{Name: "sessionid", Value: "old", Domain: "127.0.0.1", Path: "/", Expires: now.Add(-time.Minute)}},
			}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newScriptedAPI(t)
			// Upper case keeps the legacy key distinct from the canonical one.
			auth, err := newAuthenticator(s.URL+"/api/2.0/", strings.ToUpper(s.user), "pass", testOTPSecret, "", "", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			clock := installTestOTPClock(auth, time.Now())
			r := newRefresher(auth)
			defer r.close()
			if err := r.configureStore(privateDir(t)); err != nil {
				t.Fatal(err)
			}
			r.store.Now = clock.Now
			tc.save(t, r, clock.Now())

			var authErr *AuthError
			if err := r.initialize(context.Background()); !errors.As(err, &authErr) || authErr.RetryAfter != maxRetryAfter {
				t.Fatalf("first start = %v, want to wait %s", err, maxRetryAfter)
			}
			clock.Advance(maxRetryAfter + time.Second)
			if err := r.initialize(context.Background()); err != nil {
				t.Fatalf("start after the bounded wait = %v, want a login", err)
			}
			if got := s.count("login"); got != 1 {
				t.Errorf("logins = %d, want 1", got)
			}
		})
	}
}

func TestEmptyResponseIsAnErrorOnlyWhenDecoding(t *testing.T) {
	ctx := context.Background()
	s := newScriptedAPI(t)
	client, err := New(ctx, s.config())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for name, handler := range map[string]http.HandlerFunc{
		"empty 200":      answer(200, ""),
		"whitespace 200": answer(200, " \r\n\t"),
		"204":            func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
	} {
		s.handle("empty/", handler)
		var out struct{ Objects []any }
		if err := client.Get(ctx, "empty/", &out); !errors.Is(err, ErrEmptyResponse) {
			t.Errorf("%s: Get into a target = %v, want ErrEmptyResponse", name, err)
		}
		if err := client.Put(ctx, "empty/", map[string]any{}, &out); !errors.Is(err, ErrEmptyResponse) {
			t.Errorf("%s: Put into a target = %v, want ErrEmptyResponse", name, err)
		}
		if err := client.Delete(ctx, "empty/", nil); err != nil {
			t.Errorf("%s: Delete without a target = %v, want nil", name, err)
		}
	}
}

func TestUnusableOTPSecretSpendsNoLogin(t *testing.T) {
	s := newScriptedAPI(t)
	cfg := s.config()
	// The last four are valid base32 of zero bytes.
	for _, secret := range []string{"not base32!", "", "  ", "====", "A"} {
		cfg.OTPSecret = secret
		_, err := New(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "otp_secret") || strings.Contains(err.Error(), "not base32!") {
			t.Errorf("New with secret %q = %v, want the setting named without its value", secret, err)
		}
		if _, err := Login(context.Background(), cfg.BaseURL, cfg.Username, cfg.Password, secret, "", ""); err == nil {
			t.Errorf("Login accepted secret %q", secret)
		}
	}
	if got := s.count("login"); got != 0 {
		t.Errorf("logins = %d, want none", got)
	}
}

func TestAcceptedOTPIsRecordedDespiteBrokenBody(t *testing.T) {
	s := newScriptedAPI(t)
	cfg := s.config()
	cfg.SessionCacheDir = privateDir(t)
	s.handle("verify_otp", truncated(200, nil))
	start := time.Now()
	if _, err := newTestClientWithClock(context.Background(), cfg, start); err == nil {
		t.Fatal("New succeeded on a truncated OTP answer")
	}
	store, err := NewFileSessionStore(cfg.SessionCacheDir)
	if err != nil {
		t.Fatal(err)
	}
	step, ok, err := store.loadAcceptedOTPStep(context.Background(), SessionKey{Endpoint: cfg.BaseURL, Username: cfg.Username}, otpSecretBinding(cfg.OTPSecret))
	if err != nil || !ok || step != start.Unix()/30 {
		t.Fatalf("recorded step = %d, %t, %v, want %d", step, ok, err, start.Unix()/30)
	}

	s.handle("verify_otp", answer(200, `{}`))
	client, err := newTestClientWithClock(context.Background(), cfg, start)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if now := client.refresher.auth.now(); now.Unix()/30 <= step {
		t.Error("the next login replayed the accepted OTP step")
	}
}

func TestHandshakeRefusalWithBrokenBodyKeepsStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		kind   AuthKind
	}{
		{http.StatusForbidden, AuthKindPermissionDenied},
		{http.StatusTooManyRequests, AuthKindRateLimited},
	} {
		s := newScriptedAPI(t)
		s.handle("login", truncated(tc.status, http.Header{"Retry-After": {"7"}}))
		auth, err := newAuthenticator(s.URL+"/api/2.0/", s.user, "pass", testOTPSecret, "", "", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = auth.handshake(context.Background())
		var authErr *AuthError
		if !errors.As(err, &authErr) || authErr.Kind != tc.kind || authErr.RetryAfter != 7*time.Second {
			t.Errorf("status %d = %v, want kind %s and its Retry-After", tc.status, err, tc.kind)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status {
			t.Errorf("status %d: cause = %v, want it kept", tc.status, err)
		}
	}
}

func TestBrokenErrorBodyKeepsAPIStatus(t *testing.T) {
	s := newScriptedAPI(t)
	client, err := New(context.Background(), s.config())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s.handle("broken/", truncated(http.StatusForbidden, nil))
	err = client.Delete(context.Background(), "broken/", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Method != http.MethodDelete || !strings.Contains(apiErr.Body, "unreadable") {
		t.Errorf("403 with a broken body = %#v, want an APIError that says so", err)
	}
	s.handle("broken/", truncated(http.StatusOK, nil))
	if err := client.Get(context.Background(), "broken/", nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("200 with a broken body = %v, want the read error", err)
	}
}

func TestCorruptSessionEntryIsReplaced(t *testing.T) {
	ctx := context.Background()
	start := func(t *testing.T) (*scriptedAPI, Config, *Client) {
		t.Helper()
		s := newScriptedAPI(t)
		cfg := s.config()
		cfg.SessionCacheDir = privateDir(t)
		client, err := newTestClientWithFastClock(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		return s, cfg, client
	}

	t.Run("at startup", func(t *testing.T) {
		s, cfg, client := start(t)
		writeCorruptEntry(t, client.refresher.store, client.refresher.storeKey)
		again, err := newTestClientWithFastClock(ctx, cfg)
		if err != nil {
			t.Fatalf("New = %v, want a fresh login", err)
		}
		defer again.Close()
		if got := s.count("login"); got != 2 {
			t.Errorf("logins = %d, want 2", got)
		}
		if record, err := again.refresher.store.Load(ctx, again.refresher.storeKey); err != nil || len(record.Cookies) == 0 {
			t.Errorf("entry after login = %#v, %v, want it replaced", record, err)
		}
	})
	t.Run("during recovery", func(t *testing.T) {
		s, _, client := start(t)
		writeCorruptEntry(t, client.refresher.store, client.refresher.storeKey)
		s.expireSession("protected/")
		if err := client.Get(ctx, "protected/", nil); err != nil {
			t.Fatalf("Get = %v, want recovery by a fresh login", err)
		}
		if record, err := client.refresher.store.Load(ctx, client.refresher.storeKey); err != nil || record.Generation != 2 {
			t.Errorf("entry after recovery = %#v, %v, want generation 2", record, err)
		}
	})
	t.Run("accepted OTP state stays closed", func(t *testing.T) {
		s, cfg, client := start(t)
		writeCorruptEntry(t, client.refresher.store, client.refresher.storeKey)
		writeCorruptEntry(t, client.refresher.store, acceptedOTPKey(client.refresher.storeKey, otpSecretBinding(cfg.OTPSecret)))
		if _, err := newTestClientWithFastClock(ctx, cfg); !errors.Is(err, ErrOTPStateStorage) {
			t.Errorf("New = %v, want ErrOTPStateStorage", err)
		}
		if got := s.count("login"); got != 1 {
			t.Errorf("logins = %d, want no new one", got)
		}
	})
	t.Run("unsafe entry stays closed", func(t *testing.T) {
		s, cfg, client := start(t)
		path, err := client.refresher.store.entryPath(client.refresher.storeKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := newTestClientWithFastClock(ctx, cfg); !errors.Is(err, ErrSessionCacheUnsafe) {
			t.Errorf("New = %v, want ErrSessionCacheUnsafe", err)
		}
		if got := s.count("login"); got != 1 {
			t.Errorf("logins = %d, want no new one", got)
		}
	})
}

func TestUserAgentOnEveryRequest(t *testing.T) {
	ctx := context.Background()
	s := newScriptedAPI(t)
	s.handle("echo/", answer(200, `{}`))
	client, err := New(ctx, s.impersonated())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Get(ctx, "echo/", nil); err != nil {
		t.Fatal(err)
	}
	send := func(httpClient *http.Client, header http.Header) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, s.URL+"/api/2.0/echo/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header = header
		response, err := httpClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	}
	send(client.HTTPClient(), http.Header{})
	loggedIn, err := Login(ctx, s.URL+"/api/2.0/", "other-"+s.user, "secret-password", testOTPSecret, "", testAgent)
	if err != nil {
		t.Fatal(err)
	}
	send(loggedIn, http.Header{})

	s.mu.Lock()
	for step, requests := range s.requests {
		for _, r := range requests {
			if got := r.UserAgent(); got != testAgent {
				t.Errorf("%s %s User-Agent = %q, want %q", r.Method, step, got, testAgent)
			}
		}
	}
	s.mu.Unlock()

	send(client.HTTPClient(), http.Header{"User-Agent": {"caller/2"}})
	s.mu.Lock()
	defer s.mu.Unlock()
	echoes := s.requests["echo/"]
	if got := echoes[len(echoes)-1].UserAgent(); got != "caller/2" {
		t.Errorf("explicit User-Agent = %q, want it kept", got)
	}
}
