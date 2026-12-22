package locksmith

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/locksmith-hq/locksmith-go/management"
)

// RefreshBefore is how much life a token must have left to be used without a new exchange.
const RefreshBefore = 60 * time.Second

// credential is the agent's long-lived credential, or a token it was given. Its fields are
// unexported and it has no exported way to read them back.
type credential struct {
	enrollmentSecret string
	policy           string
	oidcToken        TokenFunc
	agentToken       TokenFunc
}

func (c credential) kind() string {
	switch {
	case c.enrollmentSecret != "":
		return "enrollment secret"
	case c.oidcToken != nil:
		return "workload policy " + c.policy
	default:
		return "agent token"
	}
}

// tokenSource holds the current agent token and exchanges the credential for a new one when it
// is needed.
type tokenSource struct {
	cred         credential
	controlPlane string
	http         *jsonClient
	now          func() time.Time

	mu        sync.Mutex
	token     string
	refreshAt time.Time
	inflight  *exchangeCall
}

type exchangeCall struct {
	done  chan struct{}
	token string
	err   error
}

// current returns the cached token, or runs (or joins) one exchange. The exchange runs detached
// from any one caller's context, so a caller that gives up does not fail the others; each caller
// still returns as soon as its own context is done.
func (s *tokenSource) current(ctx context.Context) (string, error) {
	if s.cred.agentToken != nil {
		return readToken(ctx, "agent", s.cred.agentToken)
	}
	s.mu.Lock()
	if s.token != "" && s.clock().Before(s.refreshAt) {
		t := s.token
		s.mu.Unlock()
		return t, nil
	}
	call := s.inflight
	if call == nil {
		call = &exchangeCall{done: make(chan struct{})}
		s.inflight = call
		go s.run(context.WithoutCancel(ctx), call)
	}
	s.mu.Unlock()

	select {
	case <-call.done:
		return call.token, call.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// refused drops a token the gateway answered 401 to, unless a newer one took its place.
func (s *tokenSource) refused(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == token {
		s.token = ""
	}
}

// clock is the wall time without Go's monotonic reading, which stops while a laptop sleeps.
func (s *tokenSource) clock() time.Time { return s.now().Round(0) }

func (s *tokenSource) run(ctx context.Context, call *exchangeCall) {
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	// The token's life counts from before the exchange, on this machine's clock: expires_at is the
	// server's, which may disagree.
	start := s.clock()
	token, life, err := s.exchange(ctx)
	s.mu.Lock()
	if err == nil {
		s.token, s.refreshAt = token, start.Add(life-RefreshBefore)
	}
	s.inflight = nil
	s.mu.Unlock()
	call.token, call.err = token, err
	close(call.done)
}

func (s *tokenSource) exchange(ctx context.Context) (string, time.Duration, error) {
	path, held := "/v1/agent-tokens", s.cred.enrollmentSecret
	var body any = management.AgentTokenRequest{EnrollmentSecret: &held}
	if s.cred.oidcToken != nil {
		oidc, err := readToken(ctx, "workload OIDC", s.cred.oidcToken)
		if err != nil {
			return "", 0, err
		}
		path, held = "/v1/workload-tokens", oidc
		body = management.WorkloadTokenRequest{Policy: s.cred.policy, Token: &oidc}
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := s.http.do(ctx, call{method: http.MethodPost, base: s.controlPlane, path: path, body: body, held: held}, &out); err != nil {
		return "", 0, err
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 {
		return "", 0, fmt.Errorf("locksmith: POST %s: the answer has no usable token", path)
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// readToken asks fn for a token and refuses an empty one.
func readToken(ctx context.Context, what string, fn TokenFunc) (string, error) {
	token, err := fn(ctx)
	if err != nil {
		return "", fmt.Errorf("locksmith: reading the %s token: %w", what, err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", errors.New("locksmith: the " + what + " token is empty")
	}
	return token, nil
}
