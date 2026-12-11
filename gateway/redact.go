// This file is hand-written (not generated). AwsCredentials carries live AWS credentials, so its
// string, Go-syntax and JSON forms redact SecretAccessKey and SessionToken. The agent client never
// returns this type; it returns locksmith.AWSCredentials instead.

package gateway

import (
	"encoding/json"
	"fmt"
)

// Redacted is what a secret is shown as.
const Redacted = "[REDACTED]"

func (v AwsCredentials) String() string {
	return fmt.Sprintf("AwsCredentials{Version: %d, AccessKeyId: %s, SecretAccessKey: %s, SessionToken: %s, Expiration: %s}",
		v.Version, v.AccessKeyId, Redacted, Redacted, v.Expiration)
}

func (v AwsCredentials) GoString() string { return "gateway." + v.String() }

func (v AwsCredentials) MarshalJSON() ([]byte, error) {
	type plain AwsCredentials
	p := plain(v)
	p.SecretAccessKey, p.SessionToken = Redacted, Redacted
	return json.Marshal(p)
}
