package locksmith

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultTimeout bounds each call of a client that was not given an HTTP client of its own, and
// every token exchange.
const DefaultTimeout = 30 * time.Second

// TokenFunc returns a bearer token. It is called whenever the SDK needs one, so it can hand out a
// token that something else keeps fresh.
type TokenFunc func(ctx context.Context) (string, error)

func fixedToken(token string) TokenFunc {
	return func(context.Context) (string, error) { return token, nil }
}

// httpClient returns a copy of hc (or of a default client) that never follows a redirect: a 307
// would send the request, and the credential in it, to another address.
func httpClient(hc *http.Client) *http.Client {
	c := http.Client{Timeout: DefaultTimeout}
	if hc != nil {
		c = *hc
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// baseURL checks that s is an absolute http or https URL and drops its trailing slashes.
func baseURL(name, s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("locksmith: the %s URL is required", name)
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("locksmith: the %s URL must be an absolute http or https URL", name)
	}
	return strings.TrimRight(s, "/"), nil
}

// jsonClient sends JSON requests and decodes JSON answers.
type jsonClient struct {
	hc        *http.Client
	userAgent string
}

// call is one JSON request. bearer is empty for the token exchanges, which send no Authorization
// header. held is a credential in the body, kept out of any error. wait is how long the server may hold the
// answer back, added to the client's time limit.
type call struct {
	method, base, path string
	bearer, held       string
	body               any
	wait               time.Duration
}

// do sends the request and decodes a 2xx answer into out. Errors name the method and path only.
func (j *jsonClient) do(ctx context.Context, c call, out any) error {
	var body io.Reader
	if c.body != nil {
		data, err := json.Marshal(c.body)
		if err != nil {
			return fmt.Errorf("locksmith: %s %s: encoding the request: %w", c.method, c.path, err)
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, c.base+c.path, body)
	if err != nil {
		return fmt.Errorf("locksmith: %s %s: %w", c.method, c.path, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", j.userAgent)
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	hc := j.hc
	if c.wait > 0 && hc.Timeout > 0 {
		longer := *hc
		longer.Timeout += c.wait
		hc = &longer
	}
	resp, err := hc.Do(req)
	if err != nil {
		return transportError(req, err)
	}
	if !success(resp) {
		return errorFromResponse(resp, c.bearer, c.held)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		// Only the decoder's description, which names a type or offset, never the body.
		return fmt.Errorf("locksmith: %s %s: decoding the answer: %w", c.method, c.path, err)
	}
	return nil
}

func success(resp *http.Response) bool { return resp.StatusCode >= 200 && resp.StatusCode <= 299 }

// transportError wraps a network failure with the call's method and path. The *url.Error from
// net/http holds the URL, which carries no credential in this API.
func transportError(req *http.Request, err error) error {
	return fmt.Errorf("locksmith: %s %s: %w", req.Method, req.URL.Path, err)
}
