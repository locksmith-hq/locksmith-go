package locksmith_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	locksmith "github.com/locksmith-hq/locksmith-sdks/go"
	"github.com/locksmith-hq/locksmith-sdks/go/gateway"
	"github.com/locksmith-hq/locksmith-sdks/go/management"
)

const (
	fakeSecret = "lse_fake-unit-test-secret"
	fakeToken  = "fake.unit-test.token"
)

// tokenServer is a control plane and gateway in one that counts exchanges and hands out tokens
// expiring at expiresAt().
type tokenServer struct {
	*httptest.Server
	exchanges atomic.Int32
	delay     time.Duration
	expiresAt func() time.Time
}

func newTokenServer(t *testing.T) *tokenServer {
	ts := &tokenServer{expiresAt: func() time.Time { return time.Now().Add(15 * time.Minute) }}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/agent-tokens":
			n := ts.exchanges.Add(1)
			time.Sleep(ts.delay)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": fmt.Sprintf("%s-%d", fakeToken, n),
				"token_type":   "Bearer",
				"expires_in":   900,
				"expires_at":   ts.expiresAt().UTC().Format(time.RFC3339),
			})
		case "/v1/grants":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"agent_id":"0190d8a4-0000-7000-8000-0000000000a1","grants":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func newAgent(t *testing.T, url string, opts ...locksmith.AgentOption) *locksmith.AgentClient {
	t.Helper()
	c, err := locksmith.NewAgentClient(append([]locksmith.AgentOption{
		locksmith.WithControlPlaneURL(url), locksmith.WithGatewayURL(url), locksmith.WithEnrollmentSecret(fakeSecret),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConcurrentCallersShareOneExchange(t *testing.T) {
	ts := newTokenServer(t)
	ts.delay = 100 * time.Millisecond
	c := newAgent(t, ts.URL)
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.ListGrants(context.Background()); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := ts.exchanges.Load(); n != 1 {
		t.Fatalf("exchanges = %d, want 1", n)
	}
}

func TestRefreshWithinSixtySecondsOfExpiry(t *testing.T) {
	ts := newTokenServer(t)
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	ts.expiresAt = func() time.Time { return clock().Add(15 * time.Minute) }
	c := newAgent(t, ts.URL, locksmith.WithClock(clock))
	ctx := context.Background()

	tok1, err := c.AccessToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 13 minutes later: 2 minutes left, still fresh.
	mu.Lock()
	now = now.Add(13 * time.Minute)
	mu.Unlock()
	if tok, _ := c.AccessToken(ctx); tok != tok1 || ts.exchanges.Load() != 1 {
		t.Fatalf("refreshed too early (exchanges %d)", ts.exchanges.Load())
	}
	// 14m30s: 30 seconds left, inside the 60-second window.
	mu.Lock()
	now = now.Add(90 * time.Second)
	mu.Unlock()
	tok2, err := c.AccessToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok2 == tok1 || ts.exchanges.Load() != 2 {
		t.Fatalf("did not refresh inside the window (exchanges %d)", ts.exchanges.Load())
	}
}

func TestWaiterContextCancelDoesNotBreakExchange(t *testing.T) {
	ts := newTokenServer(t)
	ts.delay = 200 * time.Millisecond
	c := newAgent(t, ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.AccessToken(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	// The exchange the first caller started still completes and is reused.
	if _, err := c.ListGrants(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := ts.exchanges.Load(); n != 1 {
		t.Fatalf("exchanges = %d, want 1", n)
	}
}

func TestNewAgentClientValidates(t *testing.T) {
	cases := map[string][]locksmith.AgentOption{
		"no urls":       {locksmith.WithEnrollmentSecret(fakeSecret)},
		"no credential": {locksmith.WithControlPlaneURL("http://x"), locksmith.WithGatewayURL("http://x")},
		"two credentials": {locksmith.WithControlPlaneURL("http://x"), locksmith.WithGatewayURL("http://x"),
			locksmith.WithEnrollmentSecret(fakeSecret), locksmith.WithWorkloadToken("lsw_x", "oidc")},
	}
	for name, opts := range cases {
		if _, err := locksmith.NewAgentClient(opts...); err == nil {
			t.Errorf("%s: want an error", name)
		} else if strings.Contains(err.Error(), fakeSecret) {
			t.Errorf("%s: error shows the secret", name)
		}
	}
}

func TestTransportErrorHidesSecrets(t *testing.T) {
	ts := newTokenServer(t)
	url := ts.URL
	ts.Close() // nothing listens any more
	c := newAgent(t, url)
	_, err := c.ListGrants(context.Background())
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), fakeSecret) {
		t.Fatal("transport error shows the enrollment secret")
	}
}

func TestRedaction(t *testing.T) {
	secret := "unit-secret-value"
	enroll := management.AgentEnrollment{EnrollmentSecret: &secret}
	token := management.AgentToken{AccessToken: &secret}
	req := management.AgentTokenRequest{EnrollmentSecret: &secret}
	wreq := management.WorkloadTokenRequest{Policy: "lsw_x", Token: &secret}
	oauth := management.OAuthToken{AccessToken: secret, RefreshToken: secret}
	aws := gateway.AwsCredentials{AccessKeyId: "AKIA", SecretAccessKey: secret, SessionToken: secret}
	values := []any{enroll, &enroll, token, &token, req, &req, wreq, oauth, aws, &aws,
		struct{ T management.AgentToken }{token}}
	for _, v := range values {
		s := fmt.Sprintf("%v|%+v|%#v|%s", v, v, v, v)
		if strings.Contains(s, secret) {
			t.Errorf("%T prints the secret: %s", v, s)
		}
	}
	// Response-only types redact their JSON too.
	for _, v := range []any{enroll, token, oauth, aws} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Errorf("%T JSON shows the secret", v)
		}
	}
	// Request bodies keep their real JSON: that is what is sent.
	if data, _ := json.Marshal(req); !strings.Contains(string(data), secret) {
		t.Error("AgentTokenRequest JSON lost the secret it must send")
	}
}

func TestManagementClientNeedsToken(t *testing.T) {
	if _, err := locksmith.NewManagementClient("http://x"); err == nil {
		t.Fatal("want an error without a token")
	}
	mc, err := locksmith.NewManagementClient("http://x", locksmith.WithPersonToken("person-secret"), locksmith.WithOrg("org_a"))
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v", mc, mc, mc); strings.Contains(s, "person-secret") {
		t.Fatal("management client prints the token")
	}
}

func TestPersonTokenFuncAndForOrg(t *testing.T) {
	var gotAuth, gotOrg string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotOrg = r.Header.Get("Authorization"), r.Header.Get(locksmith.OrgHeader)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"agt_a","name":"a","description":"","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z"}`)
	}))
	defer srv.Close()
	mc, err := locksmith.NewManagementClient(srv.URL, locksmith.WithPersonTokenFunc(func(context.Context) (string, error) {
		return "fresh-token", nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mc.GetAgentWithResponse(context.Background(), "agt_a", locksmith.ForOrg("org_b")); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer fresh-token" || gotOrg != "org_b" {
		t.Fatalf("auth %q org %q", gotAuth, gotOrg)
	}
}

func TestPagingStopsOnRepeatedCursor(t *testing.T) {
	c := "same"
	_, err := locksmith.Collect(context.Background(), func(ctx context.Context, cursor *string) ([]int, *string, error) {
		return []int{1}, &c, nil
	})
	if !errors.Is(err, locksmith.ErrCursorLoop) {
		t.Fatalf("err = %v", err)
	}
}
