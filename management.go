package locksmith

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/locksmith-hq/locksmith-sdks/go/management"
)

// OrgHeader is the header that selects a team workspace for a management call.
const OrgHeader = "X-Locksmith-Org"

// TokenFunc returns a bearer token for one request. It is called before every request, so it can
// hand out a token that a sign-in library keeps fresh.
type TokenFunc func(ctx context.Context) (string, error)

// ManagementClient calls the control plane's management API (spec/control-plane.json) as a person.
//
// It embeds the generated *management.ClientWithResponses, so every operation is a method on it,
// for example ListAgentsWithResponse or GetAgentWithResponse. A non-2xx answer is returned as an
// *Error (with Status, Title and Detail from the problem body) instead of a response.
type ManagementClient struct {
	*management.ClientWithResponses

	baseURL string
	org     string
}

type managementConfig struct {
	token      TokenFunc
	org        string
	httpClient *http.Client
	userAgent  string
	editors    []management.RequestEditorFn
}

// ManagementOption configures a ManagementClient.
type ManagementOption func(*managementConfig)

// WithPersonToken signs every call with this person access token.
func WithPersonToken(token string) ManagementOption {
	return func(c *managementConfig) {
		c.token = func(context.Context) (string, error) { return token, nil }
	}
}

// WithPersonTokenFunc signs every call with the token fn returns at that moment.
func WithPersonTokenFunc(fn TokenFunc) ManagementOption {
	return func(c *managementConfig) { c.token = fn }
}

// WithOrg sends X-Locksmith-Org with this org's public id (org_...) on every call, to act in a
// team workspace. Without it a person acts in their personal org. Use ForOrg for a single call.
func WithOrg(orgID string) ManagementOption {
	return func(c *managementConfig) { c.org = orgID }
}

// WithManagementHTTPClient uses this HTTP client instead of http.DefaultClient.
func WithManagementHTTPClient(hc *http.Client) ManagementOption {
	return func(c *managementConfig) { c.httpClient = hc }
}

// WithManagementUserAgent sets the User-Agent header.
func WithManagementUserAgent(ua string) ManagementOption {
	return func(c *managementConfig) { c.userAgent = ua }
}

// WithRequestEditor runs fn on every request after the SDK's own headers are set.
func WithRequestEditor(fn management.RequestEditorFn) ManagementOption {
	return func(c *managementConfig) { c.editors = append(c.editors, fn) }
}

// ForOrg returns a request editor that sends X-Locksmith-Org for one call:
//
//	mc.GetAgentWithResponse(ctx, "agt_a", locksmith.ForOrg("org_team"))
func ForOrg(orgID string) management.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		req.Header.Set(OrgHeader, orgID)
		return nil
	}
}

// NewManagementClient returns a client for the control plane at baseURL (for example
// "https://locksmith.example.com"). A person token is required: pass WithPersonToken or
// WithPersonTokenFunc.
func NewManagementClient(baseURL string, opts ...ManagementOption) (*ManagementClient, error) {
	cfg := managementConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	if baseURL == "" {
		return nil, errors.New("locksmith: the control-plane URL is required")
	}
	if cfg.token == nil {
		return nil, errors.New("locksmith: a person token is required (WithPersonToken or WithPersonTokenFunc)")
	}
	hc := cfg.httpClient
	if hc == nil {
		hc = http.DefaultClient
	}
	tokenFn, org, ua := cfg.token, cfg.org, cfg.userAgent
	if ua == "" {
		ua = userAgent
	}
	auth := func(ctx context.Context, req *http.Request) error {
		tok, err := tokenFn(ctx)
		if err != nil {
			return fmt.Errorf("locksmith: person token: %w", err)
		}
		if tok == "" {
			return errors.New("locksmith: the person token is empty")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if org != "" {
			req.Header.Set(OrgHeader, org)
		}
		req.Header.Set("User-Agent", ua)
		return nil
	}
	copts := []management.ClientOption{
		management.WithHTTPClient(errorDoer{hc}),
		management.WithRequestEditorFn(auth),
	}
	for _, e := range cfg.editors {
		copts = append(copts, management.WithRequestEditorFn(e))
	}
	inner, err := management.NewClientWithResponses(strings.TrimRight(baseURL, "/"), copts...)
	if err != nil {
		return nil, fmt.Errorf("locksmith: %w", err)
	}
	return &ManagementClient{ClientWithResponses: inner, baseURL: baseURL, org: org}, nil
}

// String never shows the person token.
func (c *ManagementClient) String() string {
	if c == nil {
		return "locksmith.ManagementClient(nil)"
	}
	org := c.org
	if org == "" {
		org = "(personal)"
	}
	return fmt.Sprintf("locksmith.ManagementClient{baseURL: %s, org: %s, token: %s}", c.baseURL, org, Redacted)
}

// GoString never shows the person token.
func (c *ManagementClient) GoString() string { return c.String() }

// errorDoer turns every non-2xx response into an *Error, so the generated client returns it as
// its error.
type errorDoer struct{ hc *http.Client }

func (d errorDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, transportError(req, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, errorFromResponse(resp)
	}
	return resp, nil
}

// transportError wraps a network failure with the call's method and path. The *url.Error from
// net/http holds the URL, which carries no credential in this API.
func transportError(req *http.Request, err error) error {
	return fmt.Errorf("locksmith: %s %s: %w", req.Method, req.URL.Path, err)
}
