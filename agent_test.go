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

	locksmith "github.com/locksmith-hq/locksmith-go"
	"github.com/locksmith-hq/locksmith-go/gateway"
	"github.com/locksmith-hq/locksmith-go/management"
)

const (
	fakeSecret = "lse_fake-unit-test-secret"
	fakeToken  = "fake.unit-test.token"
)

// tokenServer is a control plane and gateway in one that counts exchanges and hands out tokens
// that live expiresIn seconds. Its expires_at is long past, and must not matter.
type tokenServer struct {
	*httptest.Server
	exchanges atomic.Int32
	delay     time.Duration
	expiresIn int
	refuse    atomic.Bool // the gateway answers 401
}

func newTokenServer(t *testing.T) *tokenServer {
	ts := &tokenServer{expiresIn: 900}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/agent-tokens":
			n := ts.exchanges.Add(1)
			time.Sleep(ts.delay)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": fmt.Sprintf("%s-%d", fakeToken, n),
				"token_type":   "Bearer",
				"expires_in":   ts.expiresIn,
				"expires_at":   "2000-01-01T00:00:00Z",
			})
		case "/v1/grants", "/mcp":
			if ts.refuse.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"unauthenticated","request_id":"r"}`)
				return
			}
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
	t.Setenv(locksmith.EnvEnrollmentSecret, "")
	urls := []locksmith.AgentOption{locksmith.WithControlPlaneURL("http://x"), locksmith.WithGatewayURL("http://x")}
	secret := locksmith.WithEnrollmentSecret(fakeSecret)
	cases := map[string][]locksmith.AgentOption{
		"no urls":                 {secret},
		"no control plane":        {secret, locksmith.WithGatewayURL("http://x")},
		"relative url":            {secret, locksmith.WithControlPlaneURL("http://x"), locksmith.WithGatewayURL("x/y")},
		"no credential":           urls,
		"two credentials":         append(urls[:2:2], secret, locksmith.WithWorkloadToken("lsw_x", "oidc")),
		"empty enrollment secret": append(urls[:2:2], locksmith.WithEnrollmentSecret("")),
		"empty OIDC token":        append(urls[:2:2], locksmith.WithWorkloadToken("lsw_x", "")),
		"no policy":               append(urls[:2:2], locksmith.WithWorkloadToken("", "oidc")),
		"empty agent token":       append(urls[:2:2], locksmith.WithAgentToken("")),
		"nil token function":      append(urls[:2:2], locksmith.WithAgentTokenFunc(nil)),
	}
	for name, opts := range cases {
		if _, err := locksmith.NewAgentClient(opts...); err == nil {
			t.Errorf("%s: want an error", name)
		} else if strings.Contains(err.Error(), fakeSecret) {
			t.Errorf("%s: error shows the secret", name)
		}
	}
}

func TestAgentClientReadsTheEnvironment(t *testing.T) {
	ts := newTokenServer(t)
	t.Setenv(locksmith.EnvGatewayURL, ts.URL)
	t.Setenv(locksmith.EnvControlPlaneURL, ts.URL)
	t.Setenv(locksmith.EnvEnrollmentSecret, fakeSecret)
	c, err := locksmith.NewAgentClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListGrants(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStaleTokenIsUsedOnceNotExchangedTwice(t *testing.T) {
	ts := newTokenServer(t)
	ts.expiresIn = 30
	c := newAgent(t, ts.URL)
	for want := int32(1); want <= 2; want++ {
		if _, err := c.ListGrants(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := ts.exchanges.Load(); n != want {
			t.Fatalf("exchanges = %d, want %d", n, want)
		}
	}
}

func TestAgentTokenFuncIsAskedEveryCall(t *testing.T) {
	ts := newTokenServer(t)
	asked := 0
	c, err := locksmith.NewAgentClient(locksmith.WithGatewayURL(ts.URL), locksmith.WithAgentTokenFunc(func(context.Context) (string, error) {
		asked++
		return fakeToken, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.ListGrants(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 2 || ts.exchanges.Load() != 0 {
		t.Fatalf("asked %d times, %d exchanges", asked, ts.exchanges.Load())
	}
}

func TestHTTPClientSendsTheTokenOnlyToTheGateway(t *testing.T) {
	ts := newTokenServer(t)
	c := newAgent(t, ts.URL)
	hc := c.HTTPClient()
	get := func() int {
		t.Helper()
		resp, err := hc.Get(c.MCPURL())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := get(); s != 200 {
		t.Fatalf("status %d", s)
	}
	// A 401 drops the token, so the next request exchanges again.
	ts.refuse.Store(true)
	if s := get(); s != 401 {
		t.Fatalf("status %d", s)
	}
	ts.refuse.Store(false)
	if s := get(); s != 200 || ts.exchanges.Load() != 2 {
		t.Fatalf("status %d, %d exchanges", s, ts.exchanges.Load())
	}

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the request reached another origin")
	}))
	defer other.Close()
	if _, err := hc.Post(other.URL, "text/plain", strings.NewReader("x")); err == nil {
		t.Fatal("want an error for another origin")
	}
}

func TestErrorsHideWhatTheServerEchoes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"title": "Bad", "detail": string(body) + r.Header.Get("Authorization")})
	}))
	defer srv.Close()
	_, err := newAgent(t, srv.URL).ListGrants(context.Background())
	if err == nil || strings.Contains(err.Error(), fakeSecret) {
		t.Fatalf("err = %v", err)
	}
	mc, err := locksmith.NewManagementClient(srv.URL, locksmith.WithPersonToken("person-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mc.GetAgentWithResponse(context.Background(), "agt_a"); err == nil || strings.Contains(err.Error(), "person-secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestKMSRefusesAnUnexpectedAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"plaintext":"not base64!"}`)
	}))
	defer srv.Close()
	c, err := locksmith.NewAgentClient(locksmith.WithGatewayURL(srv.URL), locksmith.WithAgentToken(fakeToken))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.KMS().Verify(ctx, "kms_a", nil, nil); err == nil {
		t.Error("verify without `valid` must fail, not say false")
	}
	if _, err := c.KMS().Decrypt(ctx, "kms_a", nil, nil); err == nil || strings.Contains(err.Error(), "not base64") {
		t.Errorf("decrypt: err = %v", err)
	}
}

func TestIDsStayInTheirPathSegment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("a request was sent to %s", r.URL)
	}))
	defer srv.Close()
	agent, err := locksmith.NewAgentClient(locksmith.WithGatewayURL(srv.URL), locksmith.WithAgentToken(fakeToken))
	if err != nil {
		t.Fatal(err)
	}
	client, err := management.NewClientWithResponses(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", ".", ".."} {
		if _, err := agent.KMS().Sign(context.Background(), id, nil); err == nil {
			t.Errorf("KMS key %q: want an error", id)
		}
		if _, err := client.DeleteAgentWithResponse(context.Background(), id); err == nil {
			t.Errorf("agent %q: want an error", id)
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
		struct{ T management.AgentToken }{token}, management.GetAgentResponse{Body: []byte(secret)}}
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
	for _, opts := range [][]locksmith.ManagementOption{nil, {locksmith.WithPersonToken("")}, {locksmith.WithPersonTokenFunc(nil)}} {
		if _, err := locksmith.NewManagementClient("http://x", opts...); err == nil {
			t.Fatal("want an error without a token")
		}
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
	cursors, page := []string{"a", "b"}, 0
	_, err := locksmith.Collect(context.Background(), func(ctx context.Context, cursor *string) ([]int, *string, error) {
		page++
		return []int{1}, &cursors[page%2], nil
	})
	if !errors.Is(err, locksmith.ErrCursorLoop) {
		t.Fatalf("err = %v", err)
	}
}
