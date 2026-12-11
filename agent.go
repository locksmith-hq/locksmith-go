package locksmith

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/locksmith-hq/locksmith-sdks/go/gateway"
	"github.com/locksmith-hq/locksmith-sdks/go/management"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

// RefreshBefore is how long before expires_at the agent client exchanges for a new token.
const RefreshBefore = 60 * time.Second

// Generated gateway types the agent client returns as they are.
type (
	// Grant is one of the agent's grants: names and ids, never a value.
	Grant = gateway.Grant
	// GrantList is the answer of ListGrants.
	GrantList = gateway.GrantList
	// UUID is a secret or agent id.
	UUID = openapi_types.UUID
)

// AgentClient is what an agent uses. It holds a credential (an enrollment secret, or a workload
// policy and an OIDC token), exchanges it for a short-lived agent token on first use and again when
// the token is expired or within RefreshBefore of expiring, and calls the gateway with it.
//
// An AgentClient is safe for concurrent use; concurrent callers that need a new token share one
// exchange. Its String, GoString and JSON forms never show a credential or a token.
type AgentClient struct {
	controlPlane string
	gateway      string
	hc           *http.Client
	now          func() time.Time
	userAgent    string
	cred         credential

	mu       sync.Mutex
	token    string
	expires  time.Time
	inflight *exchangeCall
}

// credential is the agent's long-lived credential. Its fields are unexported and it has no
// exported way to read them back.
type credential struct {
	enrollmentSecret string
	policy           string
	oidcToken        func(ctx context.Context) (string, error)
}

func (c credential) kind() string {
	switch {
	case c.enrollmentSecret != "":
		return "enrollment secret"
	case c.oidcToken != nil:
		return "workload policy " + c.policy
	default:
		return "none"
	}
}

type exchangeCall struct {
	done    chan struct{}
	token   string
	expires time.Time
	err     error
}

type agentConfig struct {
	controlPlane string
	gateway      string
	hc           *http.Client
	now          func() time.Time
	userAgent    string
	cred         credential
	credCount    int
}

// AgentOption configures an AgentClient.
type AgentOption func(*agentConfig)

// WithControlPlaneURL sets the control plane's base URL, where tokens are exchanged.
func WithControlPlaneURL(u string) AgentOption {
	return func(c *agentConfig) { c.controlPlane = strings.TrimRight(u, "/") }
}

// WithGatewayURL sets the gateway's base URL, where grants, relays and AWS credentials are served.
func WithGatewayURL(u string) AgentOption {
	return func(c *agentConfig) { c.gateway = strings.TrimRight(u, "/") }
}

// WithEnrollmentSecret makes the client exchange this enrollment secret (lse_...) at
// POST /v1/agent-tokens.
func WithEnrollmentSecret(secret string) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{enrollmentSecret: secret}
		c.credCount++
	}
}

// WithWorkloadToken makes the client exchange a CI or Kubernetes OIDC token and a workload policy
// handle (lsw_...) at POST /v1/workload-tokens.
func WithWorkloadToken(policy, oidcToken string) AgentOption {
	return WithWorkloadTokenFunc(policy, func(context.Context) (string, error) { return oidcToken, nil })
}

// WithWorkloadTokenFunc is WithWorkloadToken with an OIDC token read fresh for every exchange,
// for example from a projected Kubernetes service-account token file.
func WithWorkloadTokenFunc(policy string, fn func(ctx context.Context) (string, error)) AgentOption {
	return func(c *agentConfig) {
		c.cred = credential{policy: policy, oidcToken: fn}
		c.credCount++
	}
}

// WithHTTPClient uses this HTTP client instead of a default one with a 30-second timeout.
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

// NewAgentClient returns an agent client. It needs both base URLs and exactly one credential
// (WithEnrollmentSecret, WithWorkloadToken or WithWorkloadTokenFunc). It makes no call until the
// first method that needs a token.
func NewAgentClient(opts ...AgentOption) (*AgentClient, error) {
	cfg := agentConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	switch {
	case cfg.controlPlane == "":
		return nil, errors.New("locksmith: the control-plane URL is required (WithControlPlaneURL)")
	case cfg.gateway == "":
		return nil, errors.New("locksmith: the gateway URL is required (WithGatewayURL)")
	case cfg.credCount == 0:
		return nil, errors.New("locksmith: a credential is required (WithEnrollmentSecret or WithWorkloadToken)")
	case cfg.credCount > 1:
		return nil, errors.New("locksmith: give exactly one credential")
	case cfg.cred.oidcToken != nil && cfg.cred.policy == "":
		return nil, errors.New("locksmith: the workload policy is required")
	}
	if cfg.hc == nil {
		cfg.hc = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.userAgent == "" {
		cfg.userAgent = userAgent
	}
	return &AgentClient{
		controlPlane: cfg.controlPlane,
		gateway:      cfg.gateway,
		hc:           cfg.hc,
		now:          cfg.now,
		userAgent:    cfg.userAgent,
		cred:         cfg.cred,
	}, nil
}

// String never shows the credential or the token.
func (c *AgentClient) String() string {
	if c == nil {
		return "locksmith.AgentClient(nil)"
	}
	return fmt.Sprintf("locksmith.AgentClient{controlPlane: %s, gateway: %s, credential: %s (%s), token: %s}",
		c.controlPlane, c.gateway, c.cred.kind(), Redacted, Redacted)
}

// GoString never shows the credential or the token.
func (c *AgentClient) GoString() string { return c.String() }

// MarshalJSON never shows the credential or the token.
func (c *AgentClient) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"control_plane": c.controlPlane, "gateway": c.gateway, "credential": c.cred.kind()})
}

// AccessToken returns a current agent token, exchanging for one first if needed. Most agents
// never need it; it is for calls the SDK does not wrap, such as the gateway's MCP endpoints. Treat
// the value as a secret.
func (c *AgentClient) AccessToken(ctx context.Context) (string, error) {
	return c.currentToken(ctx)
}

func (c *AgentClient) fresh(now time.Time) bool {
	return c.token != "" && now.Before(c.expires.Add(-RefreshBefore))
}

// currentToken returns the cached token, or runs (or joins) one exchange. The exchange runs
// detached from any one caller's context, so a caller that gives up does not fail the others;
// each caller still returns as soon as its own context is done.
func (c *AgentClient) currentToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.fresh(c.now()) {
		t := c.token
		c.mu.Unlock()
		return t, nil
	}
	call := c.inflight
	if call == nil {
		call = &exchangeCall{done: make(chan struct{})}
		c.inflight = call
		go c.runExchange(context.WithoutCancel(ctx), call)
	}
	c.mu.Unlock()

	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *AgentClient) runExchange(ctx context.Context, call *exchangeCall) {
	tok, exp, err := c.exchange(ctx)
	c.mu.Lock()
	if err == nil {
		c.token, c.expires = tok, exp
	}
	c.inflight = nil
	call.token, call.expires, call.err = tok, exp, err
	c.mu.Unlock()
	close(call.done)
}

func (c *AgentClient) exchange(ctx context.Context) (string, time.Time, error) {
	var (
		path string
		body any
	)
	if c.cred.enrollmentSecret != "" {
		path = "/v1/agent-tokens"
		s := c.cred.enrollmentSecret
		body = management.AgentTokenRequest{EnrollmentSecret: &s}
	} else {
		oidc, err := c.cred.oidcToken(ctx)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("locksmith: reading the workload OIDC token: %w", err)
		}
		if oidc == "" {
			return "", time.Time{}, errors.New("locksmith: the workload OIDC token is empty")
		}
		path = "/v1/workload-tokens"
		body = management.WorkloadTokenRequest{Policy: c.cred.policy, Token: &oidc}
	}
	var out struct {
		AccessToken string    `json:"access_token"`
		ExpiresIn   int64     `json:"expires_in"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	if err := c.do(ctx, http.MethodPost, c.controlPlane+path, path, "", body, &out); err != nil {
		return "", time.Time{}, err
	}
	if out.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("locksmith: POST %s: the answer has no access_token", path)
	}
	exp := out.ExpiresAt
	if exp.IsZero() {
		exp = c.now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return out.AccessToken, exp, nil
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

// Header is one HTTP header of a relayed request or response, kept in order and as written.
type Header struct {
	Name  string
	Value string
}

// RelayRequest is one HTTP call for the gateway to make with a granted secret injected.
type RelayRequest struct {
	// SecretID and Version name the grant's secret and the version to inject (Grant.SecretId and,
	// usually, *Grant.CurrentVersion).
	SecretID UUID
	Version  int
	// Method and URL of the upstream call. The URL's origin must match the secret's binding.
	Method string
	URL    string
	// Headers to send upstream. Authorization, Proxy-Authorization and Cookie are refused: the
	// gateway adds the credential.
	Headers []Header
	// Body to send, if any. Valid UTF-8 goes as text, anything else as base64.
	Body []byte
}

// RelayResponse is the upstream's answer, already redacted by the gateway. Status is the
// upstream's status, which may be an error status: that is data, not an SDK error.
type RelayResponse struct {
	Status  int
	Headers []Header
	Body    []byte
}

// Header returns the first value of the named response header (case-insensitive), or "".
func (r *RelayResponse) Header(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Relay asks the gateway to make one HTTP call with a granted secret injected (POST /v1/relay).
// It returns an *Error only when the gateway itself refuses or fails; the upstream's own status,
// headers and body come back in the RelayResponse.
func (c *AgentClient) Relay(ctx context.Context, req RelayRequest) (*RelayResponse, error) {
	if req.Method == "" || req.URL == "" {
		return nil, errors.New("locksmith: a relay needs a method and a URL")
	}
	wire := gateway.RelayRequest{
		SecretId: req.SecretID,
		Version:  req.Version,
		Method:   req.Method,
		Url:      req.URL,
	}
	if len(req.Headers) > 0 {
		hs := make(gateway.RelayRequestHeaders0, len(req.Headers))
		for i, h := range req.Headers {
			hs[i] = gateway.Header{h.Name, h.Value}
		}
		var u gateway.RelayRequest_Headers
		if err := u.FromRelayRequestHeaders0(hs); err != nil {
			return nil, fmt.Errorf("locksmith: relay headers: %w", err)
		}
		wire.Headers = &u
	}
	if len(req.Body) > 0 {
		if utf8.Valid(req.Body) {
			s := string(req.Body)
			wire.Body = &s
		} else {
			s := base64.StdEncoding.EncodeToString(req.Body)
			wire.BodyBase64 = &s
		}
	}
	var out gateway.RelayResponse
	if err := c.gatewayCall(ctx, http.MethodPost, "/v1/relay", wire, &out); err != nil {
		return nil, err
	}
	resp := &RelayResponse{Status: out.Status}
	for _, h := range out.Headers {
		if len(h) == 2 {
			resp.Headers = append(resp.Headers, Header{Name: h[0], Value: h[1]})
		}
	}
	switch {
	case out.BodyBase64 != nil:
		b, err := base64.StdEncoding.DecodeString(*out.BodyBase64)
		if err != nil {
			return nil, errors.New("locksmith: POST /v1/relay: body_base64 is not valid base64")
		}
		resp.Body = b
	case out.Body != nil:
		resp.Body = []byte(*out.Body)
	}
	return resp, nil
}

// AWSCredentialsRequest asks for short-lived AWS credentials for a bound role. Set RoleARN or
// SecretID (the binding's base-credential secret). DurationSecs is optional (default 900, at
// least 900, clamped by the grant and the binding).
type AWSCredentialsRequest struct {
	RoleARN      string
	SecretID     *UUID
	DurationSecs int
}

// AWSCredentials are short-lived AWS credentials in the AWS CLI credential_process shape. The
// secret key and session token are reachable only through their methods; String, GoString and
// MarshalJSON redact them. Use CredentialProcessJSON for the real credential_process output.
type AWSCredentials struct {
	Version     int
	AccessKeyID string
	Expiration  time.Time

	secretAccessKey string
	sessionToken    string
}

// SecretAccessKey returns the secret access key. Treat it as a secret.
func (a AWSCredentials) SecretAccessKey() string { return a.secretAccessKey }

// SessionToken returns the session token. Treat it as a secret.
func (a AWSCredentials) SessionToken() string { return a.sessionToken }

func (a AWSCredentials) String() string {
	return fmt.Sprintf("locksmith.AWSCredentials{Version: %d, AccessKeyID: %s, SecretAccessKey: %s, SessionToken: %s, Expiration: %s}",
		a.Version, a.AccessKeyID, Redacted, Redacted, a.Expiration.Format(time.RFC3339))
}

func (a AWSCredentials) GoString() string { return a.String() }

// MarshalJSON writes the credential_process shape with the secret key and session token redacted.
func (a AWSCredentials) MarshalJSON() ([]byte, error) {
	return a.credentialProcess(Redacted, Redacted)
}

// CredentialProcessJSON returns the AWS CLI credential_process JSON with the real secret key and
// session token, for a credential_process helper to print. Do not log it.
func (a AWSCredentials) CredentialProcessJSON() ([]byte, error) {
	return a.credentialProcess(a.secretAccessKey, a.sessionToken)
}

func (a AWSCredentials) credentialProcess(secret, session string) ([]byte, error) {
	return json.Marshal(struct {
		Version         int    `json:"Version"`
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		SessionToken    string `json:"SessionToken"`
		Expiration      string `json:"Expiration"`
	}{a.Version, a.AccessKeyID, secret, session, a.Expiration.UTC().Format(time.RFC3339)})
}

// AWSCredentials gets short-lived AWS credentials from STS for a bound role
// (POST /v1/aws/credentials).
func (c *AgentClient) AWSCredentials(ctx context.Context, req AWSCredentialsRequest) (*AWSCredentials, error) {
	wire := gateway.AwsCredentialsRequest{SecretId: req.SecretID}
	if req.RoleARN != "" {
		r := req.RoleARN
		wire.RoleArn = &r
	}
	if req.DurationSecs != 0 {
		d := req.DurationSecs
		wire.DurationSecs = &d
	}
	var out gateway.AwsCredentials
	if err := c.gatewayCall(ctx, http.MethodPost, "/v1/aws/credentials", wire, &out); err != nil {
		return nil, err
	}
	return &AWSCredentials{
		Version:         int(out.Version),
		AccessKeyID:     out.AccessKeyId,
		Expiration:      out.Expiration,
		secretAccessKey: out.SecretAccessKey,
		sessionToken:    out.SessionToken,
	}, nil
}

func (c *AgentClient) gatewayCall(ctx context.Context, method, path string, body, out any) error {
	tok, err := c.currentToken(ctx)
	if err != nil {
		return err
	}
	return c.do(ctx, method, c.gateway+path, path, tok, body, out)
}

// do sends one JSON request and decodes a 2xx JSON answer into out. bearer is "" for the token
// exchanges, which send no Authorization header. Errors name the method and path only.
func (c *AgentClient) do(ctx context.Context, method, url, path, bearer string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("locksmith: %s %s: encoding the request: %w", method, path, err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return fmt.Errorf("locksmith: %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return transportError(req, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errorFromResponse(resp)
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		// Only the decoder's description, which names a type or offset, never the body.
		return fmt.Errorf("locksmith: %s %s: decoding the answer: %w", method, path, err)
	}
	return nil
}
