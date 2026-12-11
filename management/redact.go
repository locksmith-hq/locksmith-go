// This file is hand-written (not generated). It keeps the secret-bearing generated types from
// printing their secrets: each implements fmt.Stringer and fmt.GoStringer, so %v, %+v, %#v and %s
// show "[REDACTED]" in place of the value. The fields themselves keep the real value, which the
// client needs to send requests and callers need to read once (for example a new enrollment secret).
//
// Types that only ever come back from the API (AgentEnrollment, AgentToken, InviteCreated,
// OAuthToken, PasswordResetLink) also redact their JSON form, so logging one with encoding/json does
// not leak it either. Request bodies keep their real JSON, because that is what is sent.

package management

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Redacted is what a secret is shown as.
const Redacted = "[REDACTED]"

func redactPtr(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return Redacted
}

func show(name string, fields ...string) string {
	return name + "{" + strings.Join(fields, ", ") + "}"
}

func (v AcceptInvite) String() string   { return show("AcceptInvite", "Token: "+redactPtr(v.Token)) }
func (v AcceptInvite) GoString() string { return "management." + v.String() }

func (v AgentEnrollment) String() string {
	return show("AgentEnrollment", fmt.Sprintf("Agent: %+v", v.Agent), "EnrollmentSecret: "+redactPtr(v.EnrollmentSecret))
}
func (v AgentEnrollment) GoString() string { return "management." + v.String() }
func (v AgentEnrollment) MarshalJSON() ([]byte, error) {
	type plain AgentEnrollment
	p := plain(v)
	if p.EnrollmentSecret != nil {
		r := Redacted
		p.EnrollmentSecret = &r
	}
	return json.Marshal(p)
}

func (v AgentToken) String() string {
	return show("AgentToken", "AccessToken: "+redactPtr(v.AccessToken), "ExpiresAt: "+v.ExpiresAt.String(),
		fmt.Sprintf("ExpiresIn: %d", v.ExpiresIn), "TokenType: "+v.TokenType)
}
func (v AgentToken) GoString() string { return "management." + v.String() }
func (v AgentToken) MarshalJSON() ([]byte, error) {
	type plain AgentToken
	p := plain(v)
	if p.AccessToken != nil {
		r := Redacted
		p.AccessToken = &r
	}
	return json.Marshal(p)
}

func (v AgentTokenRequest) String() string {
	return show("AgentTokenRequest", "EnrollmentSecret: "+redactPtr(v.EnrollmentSecret))
}
func (v AgentTokenRequest) GoString() string { return "management." + v.String() }

func (v EnteredCode) String() string   { return show("EnteredCode", "Code: "+Redacted) }
func (v EnteredCode) GoString() string { return "management." + v.String() }

func (v InviteCreated) String() string {
	return show("InviteCreated", fmt.Sprintf("Emailed: %t", v.Emailed), fmt.Sprintf("Invite: %+v", v.Invite), "Token: "+redactPtr(v.Token))
}
func (v InviteCreated) GoString() string { return "management." + v.String() }
func (v InviteCreated) MarshalJSON() ([]byte, error) {
	type plain InviteCreated
	p := plain(v)
	if p.Token != nil {
		r := Redacted
		p.Token = &r
	}
	return json.Marshal(p)
}

func (v NewSecretVersion) String() string {
	return show("NewSecretVersion", "Value: "+redactPtr(v.Value))
}
func (v NewSecretVersion) GoString() string { return "management." + v.String() }

func (v OAuthToken) String() string {
	return show("OAuthToken", "AccessToken: "+Redacted, fmt.Sprintf("ExpiresIn: %d", v.ExpiresIn),
		"RefreshToken: "+Redacted, "TokenType: "+v.TokenType)
}
func (v OAuthToken) GoString() string { return "management." + v.String() }
func (v OAuthToken) MarshalJSON() ([]byte, error) {
	type plain OAuthToken
	p := plain(v)
	p.AccessToken, p.RefreshToken = Redacted, Redacted
	return json.Marshal(p)
}

func (v OAuthTokenRequest) String() string {
	return show("OAuthTokenRequest", "GrantType: "+v.GrantType, "Assertion: "+redactPtr(v.Assertion),
		"Code: "+redactPtr(v.Code), "CodeVerifier: "+redactPtr(v.CodeVerifier), "RefreshToken: "+redactPtr(v.RefreshToken))
}
func (v OAuthTokenRequest) GoString() string { return "management." + v.String() }

func (v PasswordResetDone) String() string {
	return show("PasswordResetDone", "Password: "+redactPtr(v.Password), "Token: "+redactPtr(v.Token))
}
func (v PasswordResetDone) GoString() string { return "management." + v.String() }

func (v PasswordResetLink) String() string {
	return show("PasswordResetLink", "ExpiresAt: "+v.ExpiresAt.String(), "Token: "+Redacted)
}
func (v PasswordResetLink) GoString() string { return "management." + v.String() }
func (v PasswordResetLink) MarshalJSON() ([]byte, error) {
	type plain PasswordResetLink
	p := plain(v)
	p.Token = Redacted
	return json.Marshal(p)
}

func (v SetupClaim) String() string   { return show("SetupClaim", "Token: "+redactPtr(v.Token)) }
func (v SetupClaim) GoString() string { return "management." + v.String() }

func (v WorkloadTokenRequest) String() string {
	return show("WorkloadTokenRequest", "Policy: "+v.Policy, "Token: "+redactPtr(v.Token))
}
func (v WorkloadTokenRequest) GoString() string { return "management." + v.String() }
