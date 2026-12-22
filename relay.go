package locksmith

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/locksmith-hq/locksmith-go/gateway"
)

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

// String shows the status and the body's size, not the headers or the body.
func (r RelayResponse) String() string {
	return fmt.Sprintf("locksmith.RelayResponse{Status: %d, Headers: %d, Body: %d bytes}", r.Status, len(r.Headers), len(r.Body))
}

// GoString is String.
func (r RelayResponse) GoString() string { return r.String() }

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
