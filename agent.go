package locksmith

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/locksmith-hq/locksmith-go/gateway"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// Environment variables an agent client reads when the matching option is not given.
const (
	EnvGatewayURL       = "LOCKSMITH_GATEWAY_URL"
	EnvControlPlaneURL  = "LOCKSMITH_CONTROL_PLANE_URL"
	EnvEnrollmentSecret = "LOCKSMITH_ENROLLMENT_SECRET"
	EnvAPIKey           = "LOCKSMITH_API_KEY" // read by NewManagementClient
)

// Generated gateway types the agent client returns as they are.
type (
	// Grant is one of the agent's grants: names and ids, never a value.
	Grant = gateway.Grant
	// GrantList is the answer of ListGrants.
	GrantList = gateway.GrantList
	// UUID is a secret or agent id.
	UUID = openapi_types.UUID
)

// AgentClient is what an agent uses. It exchanges a credential (an enrollment secret, or a workload
// policy and an OIDC token) for a short-lived agent token on first use, and again before a call
// when the token has less than RefreshBefore left, and calls the gateway with it.
//
// An AgentClient is safe for concurrent use; concurrent callers that need a new token share one
// exchange. No call is retried and no redirect is followed. A 401 from the gateway fails that call
// and drops the token, so the next call exchanges again. Its String, GoString and JSON forms never
// show a credential or a token.
type AgentClient struct {
	controlPlane string
	gateway      string
	http         *jsonClient
	tokens       *tokenSource
}

type agentConfig struct {
	controlPlane string
	gateway      string
	hc           *http.Client
	now          func() time.Time
	userAgent    string
	cred         credential
	credCount    int
	empty        bool
}

// AgentOption configures an AgentClient.
type AgentOption func(*agentConfig)

// WithControlPlaneURL sets the control plane's base URL, where tokens are exchanged.
func WithControlPlaneURL(u string) AgentOption {
	return func(c *agentConfig) { c.controlPlane = u }
}

// WithGatewayURL sets the gateway's base URL, where grants, relays and AWS credentials are served.
func WithGatewayURL(u string) AgentOption {
	return func(c *agentConfig) { c.gateway = u }
}

// WithEnrollmentSecret makes the client exchange this enrollment secret (lse_...) at
// POST /v1/agent-tokens.
func WithEnrollmentSecret(secret string) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{enrollmentSecret: secret}
		c.empty = c.empty || secret == ""
		c.credCount++
	}
}

// WithWorkloadToken makes the client exchange a CI or Kubernetes OIDC token and a workload policy
// handle (lsw_...) at POST /v1/workload-tokens.
func WithWorkloadToken(policy, oidcToken string) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{policy: policy, oidcToken: fixedToken(oidcToken)}
		c.empty = c.empty || oidcToken == ""
		c.credCount++
	}
}

// WithWorkloadTokenFunc is WithWorkloadToken with an OIDC token read fresh for every exchange,
// for example from a projected Kubernetes service-account token file.
func WithWorkloadTokenFunc(policy string, fn TokenFunc) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{policy: policy, oidcToken: fn}
		c.empty = c.empty || fn == nil
		c.credCount++
	}
}

// WithAgentToken uses an agent token you already have. The client cannot renew it.
func WithAgentToken(token string) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{agentToken: fixedToken(token)}
		c.empty = c.empty || token == ""
		c.credCount++
	}
}

// WithAgentTokenFunc asks fn for an agent token before every call.
func WithAgentTokenFunc(fn TokenFunc) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{agentToken: fn}
		c.empty = c.empty || fn == nil
		c.credCount++
	}
}

// WithHTTPClient uses a copy of this HTTP client, with redirects off, instead of a default one with
// a 30-second timeout.
func WithHTTPClient(hc *http.Client) AgentOption {
	return func(c *agentConfig) { c.hc = hc }
}

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) AgentOption {
	return func(c *agentConfig) { c.now = now }
}

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) AgentOption {
	return func(c *agentConfig) { c.userAgent = ua }
}

// NewAgentClient returns an agent client. It needs the gateway's URL and exactly one credential
// (WithEnrollmentSecret, WithWorkloadToken or WithAgentToken), and the control plane's URL unless it
// is given an agent token. The URLs and the enrollment secret fall back to the environment
// (EnvGatewayURL, EnvControlPlaneURL, EnvEnrollmentSecret). It makes no call until the first method
// that needs a token.
func NewAgentClient(opts ...AgentOption) (*AgentClient, error) {
	cfg := agentConfig{now: time.Now, userAgent: userAgent}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.credCount == 0 {
		if secret := os.Getenv(EnvEnrollmentSecret); secret != "" {
			WithEnrollmentSecret(secret)(&cfg)
		}
	}
	switch {
	case cfg.credCount == 0:
		return nil, errors.New("locksmith: a credential is required (WithEnrollmentSecret, WithWorkloadToken or WithAgentToken)")
	case cfg.credCount > 1:
		return nil, errors.New("locksmith: give exactly one credential")
	case cfg.empty:
		return nil, errors.New("locksmith: the credential is empty")
	case cfg.cred.oidcToken != nil && cfg.cred.policy == "":
		return nil, errors.New("locksmith: the workload policy is required")
	}
	gatewayURL, err := baseURL("gateway", orEnv(cfg.gateway, EnvGatewayURL))
	if err != nil {
		return nil, err
	}
	controlPlane := orEnv(cfg.controlPlane, EnvControlPlaneURL)
	if controlPlane != "" || cfg.cred.agentToken == nil {
		if controlPlane, err = baseURL("control-plane", controlPlane); err != nil {
			return nil, err
		}
	}
	jc := &jsonClient{hc: httpClient(cfg.hc), userAgent: cfg.userAgent}
	return &AgentClient{
		controlPlane: controlPlane,
		gateway:      gatewayURL,
		http:         jc,
		tokens:       &tokenSource{cred: cfg.cred, controlPlane: controlPlane, http: jc, now: cfg.now},
	}, nil
}

func orEnv(value, name string) string {
	if value != "" {
		return value
	}
	return os.Getenv(name)
}

// String never shows the credential or the token.
func (c *AgentClient) String() string {
	if c == nil {
		return "locksmith.AgentClient(nil)"
	}
	return fmt.Sprintf("locksmith.AgentClient{controlPlane: %s, gateway: %s, credential: %s (%s), token: %s}",
		c.controlPlane, c.gateway, c.tokens.cred.kind(), Redacted, Redacted)
}

// GoString never shows the credential or the token.
func (c *AgentClient) GoString() string { return c.String() }

// MarshalJSON never shows the credential or the token.
func (c *AgentClient) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"control_plane": c.controlPlane, "gateway": c.gateway, "credential": c.tokens.cred.kind()})
}

// AccessToken returns a current agent token, exchanging for one first if needed. Call it to check
// the credential up front, or for calls the SDK does not wrap; for HTTP and MCP clients that talk to
// the gateway, HTTPClient is safer. Treat the value as a secret.
func (c *AgentClient) AccessToken(ctx context.Context) (string, error) {
	return c.tokens.current(ctx)
}

// ListGrants lists the agent's unexpired grants (GET /v1/grants).
func (c *AgentClient) ListGrants(ctx context.Context) (*GrantList, error) {
	var out GrantList
	if err := c.gatewayCall(ctx, http.MethodGet, "/v1/grants", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListMCPUpstreams lists the names of the upstream MCP servers the agent may use through the
// gateway's /mcp/upstream/{name} (GET /v1/mcp/upstreams).
func (c *AgentClient) ListMCPUpstreams(ctx context.Context) ([]string, error) {
	var out gateway.UpstreamList
	if err := c.gatewayCall(ctx, http.MethodGet, "/v1/mcp/upstreams", nil, &out); err != nil {
		return nil, err
	}
	return out.Upstreams, nil
}

func (c *AgentClient) gatewayCall(ctx context.Context, method, path string, body, out any) error {
	return c.gatewaySend(ctx, call{method: method, path: path, body: body}, out)
}

// gatewaySend sends req to the gateway with the agent token, and drops a token the gateway refuses.
func (c *AgentClient) gatewaySend(ctx context.Context, req call, out any) error {
	token, err := c.tokens.current(ctx)
	if err != nil {
		return err
	}
	req.base, req.bearer = c.gateway, token
	err = c.http.do(ctx, req, out)
	var refused *Error
	if errors.As(err, &refused) && refused.Status == http.StatusUnauthorized {
		c.tokens.refused(token)
	}
	return err
}
