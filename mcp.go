package locksmith

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// MCPURL is the gateway's own MCP endpoint, for an MCP client that uses HTTPClient.
func (c *AgentClient) MCPURL() string { return c.gateway + "/mcp" }

// HTTPClient returns an HTTP client that adds a fresh agent token to every request, for an MCP or
// HTTP client that talks to the gateway directly. It refuses any origin other than the gateway's,
// follows no redirect and has no overall timeout, because MCP responses may stream.
func (c *AgentClient) HTTPClient() *http.Client {
	hc := httpClient(c.http.hc)
	hc.Timeout = 0
	hc.Transport = &gatewayTransport{agent: c, base: hc.Transport}
	return hc
}

type gatewayTransport struct {
	agent *AgentClient
	base  http.RoundTripper
}

func (t *gatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.send(req)
	if err != nil && resp == nil && req.Body != nil {
		_ = req.Body.Close() // a RoundTripper closes the body on every path
	}
	return resp, err
}

func (t *gatewayTransport) send(req *http.Request) (*http.Response, error) {
	gateway, err := url.Parse(t.agent.gateway)
	if err != nil || origin(req.URL) != origin(gateway) {
		return nil, fmt.Errorf("locksmith: refused to send the agent token to another origin than the gateway")
	}
	token, err := t.agent.tokens.current(req.Context())
	if err != nil {
		return nil, err
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+token)
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		t.agent.tokens.refused(token)
	}
	return resp, err
}

func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	return strings.ToLower(u.Scheme+"://"+u.Hostname()) + ":" + port
}
