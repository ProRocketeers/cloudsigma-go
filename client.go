package cloudsigma

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultTimeout = 60 * time.Second

// maxResponseBytes caps the response body Client.do will read. An oversized
// body fails with ErrResponseTooLarge rather than being silently truncated.
const maxResponseBytes = 8 << 20

// Config configures a Client. BaseURL follows the same convention as Login:
// host and path without a scheme, e.g. "prg1.t-cloud.eu/api/2.0/". A scheme is
// accepted too, which lets tests point the client at an httptest server.
type Config struct {
	BaseURL   string
	Username  string
	Password  string
	OTPSecret string
	// Impersonate is the UUID of the user to act as, or empty for none. Login
	// fails unless the API then reports exactly this UUID as the current user.
	Impersonate string
	// UserAgent is sent with every request that sets no User-Agent of its own.
	UserAgent string
	Timeout   time.Duration
	// SessionCacheDir enables local, private session reuse when nonempty.
	// It coordinates only processes sharing this directory on one host.
	SessionCacheDir string
	// OnAuthEvent receives bounded authentication lifecycle and individual
	// login/OTP request-attempt events. It is installed before New sends its
	// first handshake request.
	OnAuthEvent AuthEventHandler
}

// New performs the login handshake under ctx and returns a ready Client. Each
// call authenticates independently: unlike Login there is no cache, so a
// long-running controller gets its own session and its own refresh path.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("cloudsigma: BaseURL is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	auth, err := newAuthenticatorWithEvents(cfg.BaseURL, cfg.Username, cfg.Password, cfg.OTPSecret, cfg.Impersonate, cfg.UserAgent, timeout, cfg.OnAuthEvent)
	if err != nil {
		return nil, err
	}
	refresher := newRefresher(auth)
	if err := refresher.configureStore(cfg.SessionCacheDir); err != nil {
		return nil, err
	}
	if err := refresher.initialize(ctx); err != nil {
		return nil, err
	}

	return &Client{
		http:      refresher.client(),
		base:      auth.root,
		refresher: refresher,
	}, nil
}

// Client is a JSON client for the CloudSigma 2.0 API. It shares one session
// across all goroutines and transparently recovers from session expiry.
type Client struct {
	http      *http.Client
	base      string
	refresher *refresher
}

// Close cancels any in-progress session recovery. It does not log out the
// server-side session, which may also be used by another local process.
func (c *Client) Close() {
	if c != nil && c.refresher != nil {
		c.refresher.close()
	}
}

// HTTPClient returns the underlying client, for callers that need to drive the
// SDK or issue bespoke requests through the same session. It follows no
// redirect: a 3xx is returned as the response, or as a *url.Error when its
// Location header is malformed.
func (c *Client) HTTPClient() *http.Client { return c.http }

// Get issues a GET and decodes the JSON response into out (when non-nil). Like
// Post, Put and Delete it follows no redirect: a 3xx is an *APIError, or the
// *url.Error net/http returns when the Location header is malformed. A 2xx
// without a body is ErrEmptyResponse when out is non-nil.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// Post issues a POST with a JSON-encoded body and decodes the JSON response
// into out (when non-nil).
func (c *Client) Post(ctx context.Context, path string, body any, out any) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

// Put issues a PUT with a JSON-encoded body and decodes the JSON response into
// out (when non-nil).
func (c *Client) Put(ctx context.Context, path string, body any, out any) error {
	return c.do(ctx, http.MethodPut, path, body, out)
}

// Delete issues a DELETE and decodes the JSON response into out (when non-nil).
func (c *Client) Delete(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodDelete, path, nil, out)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(payload)
	}

	endpoint := c.base + strings.TrimPrefix(path, "/")
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	if userAgent := c.refresher.auth.userAgent; userAgent != "" {
		request.Header.Set("User-Agent", userAgent)
	}

	response, err := c.http.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// The refreshing transport surfaces persistent session loss as an
		// *APIError; unwrap it so callers see the same typed shape as the
		// ordinary non-2xx path instead of a *url.Error.
		var authErr *AuthError
		if errors.As(err, &authErr) {
			return authErr
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			return apiErr
		}
		return err
	}
	defer func() { _ = response.Body.Close() }()

	payload, readErr := readCapped(response.Body, maxResponseBytes)
	if response.StatusCode < 200 || response.StatusCode > 299 {
		body := strings.TrimSpace(string(payload))
		if readErr != nil {
			body = unreadBody(readErr, maxResponseBytes)
		}
		return &APIError{
			StatusCode: response.StatusCode,
			Body:       body,
			Method:     method,
			URL:        endpoint,
		}
	}
	if readErr != nil {
		return readErr
	}
	if out == nil {
		return nil
	}
	if len(bytes.TrimSpace(payload)) == 0 {
		return fmt.Errorf("%w: %s %s answered %d", ErrEmptyResponse, method, endpoint, response.StatusCode)
	}
	return json.Unmarshal(payload, out)
}
