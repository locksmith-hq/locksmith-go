# Changelog

## Unreleased (0.1.0-beta.1)

First version in its own repository, moved from `locksmith-sdks` with its history.

### Added

- `agent.KMS()`: encrypt, decrypt, re-encrypt, data keys, sign, verify and MACs with a KMS key the agent has a grant on.
- The management client covers the whole current API (324 operations).
- `agent.GCPCredentials`: a short-lived Google Cloud access token for a bound service account.
- `agent.ApprovalStatus`, `Error.ApprovalID` and `Error.ApprovalURL`: wait for a person to approve a call the gateway held, then make it
  again.
- `WithAgentToken` and `WithAgentTokenFunc`, for a token minted elsewhere.
- `agent.HTTPClient()` and `agent.MCPURL()` for MCP clients: the token goes to the gateway's origin only.
- The URLs and the enrollment secret can come from the environment.
- `Error.Detail` and the error's text say why the gateway refused a call, when it explains it.
- `WithAPIKey`, and `LOCKSMITH_API_KEY` for a `ManagementClient` given no token.

### Fixed

- A token's life is counted from `expires_in` on the local clock, so a wrong system clock no longer causes an exchange
  before every call or the use of a dead token. Time asleep counts too.
- After the gateway refuses a token with 401, the next call exchanges again instead of failing until the token expires.
- Redirects are never followed: a 307 would have posted the enrollment secret to another address.
- A token exchange has a time limit even when the first caller has none, so it can no longer hang every later call.
- The management client times out after 30 seconds by default; it had no limit.
- An empty credential is refused when the client is made.
- Printing a raw management response no longer shows its body, which can hold a one-time credential.
- Every generated type with a credential field is redacted. The list was kept by hand and had fallen behind the API.
- A credential that a server echoes in an error is taken out of it.
- Paging stops on any repeated cursor, not only on two equal ones in a row.
- An id of `..` is refused. It used to be dropped from the URL, so the call reached another resource.

### Changed

- Needs Go 1.26 or later, the older of the two releases that Go supports.
- The module path is `github.com/locksmith-hq/locksmith-go`.
