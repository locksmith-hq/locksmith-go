package locksmith

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/locksmith-hq/locksmith-go/management"
)

// OrgHeader is the header that selects a team workspace for a management call.
const OrgHeader = "X-Locksmith-Org"

// ManagementClient calls the control plane's management API (spec/control-plane.json), with an
// API key or as a person.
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
	tokenSet   bool // an option chose the token, so the environment is not asked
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
		c.token, c.tokenSet = nil, true
		if token != "" {
			c.token = fixedToken(token)
		}
	}
}

// WithPersonTokenFunc signs every call with the token fn returns at that moment.
func WithPersonTokenFunc(fn TokenFunc) ManagementOption {
	return func(c *managementConfig) { c.token, c.tokenSet = fn, true }
}

// WithAPIKey signs every call with this API key (lsuk_... or lssk_...).
func WithAPIKey(key string) ManagementOption { return WithPersonToken(key) }

// WithOrg sends X-Locksmith-Org with this org's public id (org_...) on every call, to act in a
// team workspace. Without it a person acts in their personal org. Use ForOrg for a single call.
func WithOrg(orgID string) ManagementOption {
	return func(c *managementConfig) { c.org = orgID }
}

// WithManagementHTTPClient uses this HTTP client (a copy, with redirects off) instead of
// a default one with a 30-second timeout.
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

// NewManagementClient returns a client for the control plane at controlPlaneURL (for example
// "https://locksmith.example.com"). It signs in with WithAPIKey, WithPersonToken or
// WithPersonTokenFunc; without any of them, with the API key in EnvAPIKey.
func NewManagementClient(controlPlaneURL string, opts ...ManagementOption) (*ManagementClient, error) {
	cfg := managementConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	base, err := baseURL("control-plane", controlPlaneURL)
	if err != nil {
		return nil, err
	}
	if key := os.Getenv(EnvAPIKey); !cfg.tokenSet && key != "" {
		cfg.token = fixedToken(key)
	}
	if cfg.token == nil {
		return nil, errors.New("locksmith: an API key or a person token is required (WithAPIKey, WithPersonToken, WithPersonTokenFunc or " + EnvAPIKey + ")")
	}
	tokenFn, org, ua := cfg.token, cfg.org, cfg.userAgent
	if ua == "" {
		ua = userAgent
	}
	auth := func(ctx context.Context, req *http.Request) error {
		tok, err := readToken(ctx, "person", tokenFn)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if org != "" {
			req.Header.Set(OrgHeader, org)
		}
		req.Header.Set("User-Agent", ua)
		return nil
	}
	copts := []management.ClientOption{
		management.WithHTTPClient(errorDoer{httpClient(cfg.httpClient)}),
		management.WithRequestEditorFn(auth),
	}
	for _, e := range cfg.editors {
		copts = append(copts, management.WithRequestEditorFn(e))
	}
	inner, err := management.NewClientWithResponses(base, copts...)
	if err != nil {
		return nil, fmt.Errorf("locksmith: %w", err)
	}
	return &ManagementClient{ClientWithResponses: inner, baseURL: base, org: org}, nil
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

// MarshalJSON never shows the person token.
func (c *ManagementClient) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"control_plane": c.baseURL, "org": c.org})
}

// errorDoer turns every non-2xx response into an *Error, so the generated client returns it as
// its error.
type errorDoer struct{ hc *http.Client }

func (d errorDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, transportError(req, err)
	}
	if !success(resp) {
		return nil, errorFromResponse(resp, strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
	}
	return resp, nil
}
