package locksmith

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Error is returned for every non-2xx answer from the control plane or the gateway.
//
// A control-plane error (an RFC 9457 problem) fills Type, Title and Detail. A gateway error fills
// Slug (the `error` field, such as "no_grant" or "unauthenticated"), RequestID, Detail when the
// gateway explains the refusal and, for "bad_request", Reason. Status is always the HTTP status. Use errors.As to get one:
//
//	var lerr *locksmith.Error
//	if errors.As(err, &lerr) && lerr.Status == 404 { ... }
//
// An Error never holds a request body, a header or a credential, so it is safe to log.
type Error struct {
	// Status is the HTTP status code of the response.
	Status int
	// Method and Path name the call that failed, such as "POST" and "/v1/relay" (no query string).
	Method string
	Path   string

	// Gateway errors.
	Slug      string
	RequestID string
	Reason    string
	// ApprovalID names the approval a person decides, for "approval_required" and "approval_denied". Ask
	// AgentClient.ApprovalStatus about it.
	ApprovalID string
	// ApprovalURL is the page where a person decides, when the gateway knows it.
	ApprovalURL string

	// Control-plane problems (RFC 9457).
	Type  string
	Title string
	// Detail explains the error in a sentence. The gateway sends it too, for some refusals.
	Detail string
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("locksmith: ")
	if e.Method != "" {
		b.WriteString(e.Method)
		b.WriteString(" ")
		b.WriteString(e.Path)
		b.WriteString(": ")
	}
	fmt.Fprintf(&b, "%d", e.Status)
	switch {
	case e.Slug != "":
		b.WriteString(" ")
		b.WriteString(e.Slug)
		if e.Reason != "" {
			b.WriteString(" (" + e.Reason + ")")
		}
	case e.Title != "":
		b.WriteString(" ")
		b.WriteString(e.Title)
	default:
		if t := http.StatusText(e.Status); t != "" {
			b.WriteString(" ")
			b.WriteString(t)
		}
	}
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	if e.RequestID != "" {
		b.WriteString(" [request_id " + e.RequestID + "]")
	}
	return b.String()
}

// maxErrorBody bounds how much of an error body is read.
const maxErrorBody = 64 << 10

// errorFromResponse builds an *Error from a non-2xx response and closes its body. Only the known,
// fixed fields of a problem or a gateway error are kept, without any of the held credentials; the
// raw body is never put in the error.
func errorFromResponse(resp *http.Response, held ...string) *Error {
	defer resp.Body.Close()
	e := &Error{Status: resp.StatusCode}
	if resp.Request != nil {
		e.Method = resp.Request.Method
		if resp.Request.URL != nil {
			e.Path = resp.Request.URL.Path
		}
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	var body struct {
		Error     string `json:"error"`
		RequestID string `json:"request_id"`
		Reason    string `json:"reason"`
		Type      string `json:"type"`
		Title     string `json:"title"`
		Detail    string `json:"detail"`
		Message   string `json:"message"`

		ApprovalID  string `json:"approval_id"`
		ApprovalURL string `json:"approval_url"`
	}
	if json.Unmarshal(data, &body) == nil {
		e.Slug, e.RequestID, e.Reason = body.Error, body.RequestID, body.Reason
		e.ApprovalID, e.ApprovalURL = body.ApprovalID, body.ApprovalURL
		e.Type, e.Title, e.Detail = body.Type, body.Title, body.Detail
		if e.Slug != "" && e.Detail == "" {
			e.Detail = body.Message // The gateway's name for its explanation.
		}
	}
	for _, field := range []*string{&e.Slug, &e.RequestID, &e.Reason, &e.ApprovalID, &e.ApprovalURL, &e.Type, &e.Title, &e.Detail} {
		for _, secret := range held {
			if secret != "" {
				*field = strings.ReplaceAll(*field, secret, Redacted)
			}
		}
	}
	return e
}
