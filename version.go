// Package locksmith is the Go SDK for Locksmith.
//
// It has two clients:
//
//   - ManagementClient, for a person or an admin tool, calls the management API
//     (spec/control-plane.json) with a person's access token. It wraps the generated client in
//     package management.
//   - AgentClient, for an agent, exchanges an enrollment secret or a workload OIDC token for a
//     short-lived agent token, keeps it fresh, lists its grants, asks the gateway to relay HTTP
//     calls with a secret injected and uses KMS keys. It never sees a stored secret value.
//
// Errors from either API are *Error. No credential the SDK is given or receives appears in an
// error, or in the string, Go-syntax or JSON form of any SDK value.
package locksmith

import "github.com/locksmith-hq/locksmith-go/internal/redact"

// Version is the SDK version.
const Version = "0.1.0-beta.1"

const userAgent = "locksmith-sdk-go/" + Version

// Redacted is what a secret is shown as.
const Redacted = redact.Redacted
