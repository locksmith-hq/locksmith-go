package locksmith

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/locksmith-hq/locksmith-go/gateway"
)

// GCPCredentialsRequest asks for a Google Cloud access token. Zero fields are left out.
type GCPCredentialsRequest struct {
	// SecretID is the binding's cloud role; needed when the agent can use more than one.
	SecretID *UUID
	// DurationSecs is the lifetime asked for: 900 by default, at most 3600. A grant that allows less gets less.
	DurationSecs int
}

// GCPCredentials is a short-lived Google Cloud access token. Read the token with AccessToken; no printed or JSON form
// shows it.
type GCPCredentials struct {
	// ServiceAccount is the service account the token acts as.
	ServiceAccount string
	ExpiresAt      time.Time

	accessToken string
}

// AccessToken returns the token, to send as `Authorization: Bearer`.
func (g GCPCredentials) AccessToken() string { return g.accessToken }

func (g GCPCredentials) String() string {
	return fmt.Sprintf("locksmith.GCPCredentials{ServiceAccount: %s, AccessToken: %s, ExpiresAt: %s}",
		g.ServiceAccount, Redacted, g.ExpiresAt.Format(time.RFC3339))
}

// GoString implements fmt.GoStringer, so %#v is redacted too.
func (g GCPCredentials) GoString() string { return g.String() }

// MarshalJSON writes the credentials with the token redacted.
func (g GCPCredentials) MarshalJSON() ([]byte, error) { return json.Marshal(g.String()) }

// GCPCredentials gets a short-lived access token of a bound Google Cloud service account.
func (c *AgentClient) GCPCredentials(ctx context.Context, req GCPCredentialsRequest) (*GCPCredentials, error) {
	wire := gateway.GcpCredentialsRequest{SecretId: req.SecretID}
	if req.DurationSecs != 0 {
		wire.DurationSecs = &req.DurationSecs
	}
	var out gateway.GcpCredentials
	if err := c.gatewayCall(ctx, http.MethodPost, "/v1/gcp/credentials", wire, &out); err != nil {
		return nil, err
	}
	return &GCPCredentials{ServiceAccount: out.ServiceAccount, ExpiresAt: out.ExpiresAt, accessToken: out.AccessToken}, nil
}
