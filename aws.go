package locksmith

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/locksmith-hq/locksmith-go/gateway"
)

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
