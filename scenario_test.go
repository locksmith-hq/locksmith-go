package locksmith_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	locksmith "github.com/locksmith-hq/locksmith-go"
	"github.com/locksmith-hq/locksmith-go/management"
)

const fixturesDir = "fixtures"

// canary holds the values from fixtures/canary.json. The tests feed them to the SDK as inputs
// (enrollment secret, OIDC token, person token) and the mock server returns the others.
type canary struct {
	Values map[string]string `json:"values"`
}

func loadCanary(t *testing.T) canary {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixturesDir, "canary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c canary
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"enrollment_secret", "agent_token", "agent_token_2", "person_token", "oidc_token", "aws_secret", "aws_session", "kms_plaintext", "kms_data_key"} {
		if c.Values[k] == "" {
			t.Fatalf("canary.json has no %s", k)
		}
	}
	return c
}

// mock is one running fixtures/mock_server.py.
type mock struct {
	URL string
	cmd *exec.Cmd
}

func startMock(t *testing.T, scenario string) *mock {
	t.Helper()
	cmd := exec.Command("python3", filepath.Join(fixturesDir, "mock_server.py"), scenario)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start mock server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	select {
	case line, ok := <-lines:
		var port int
		if !ok || func() bool { _, err := fmt.Sscanf(line, "PORT %d", &port); return err != nil }() {
			t.Fatalf("mock server printed %q, want PORT <n>", line)
		}
		return &mock{URL: fmt.Sprintf("http://127.0.0.1:%d", port), cmd: cmd}
	case <-time.After(10 * time.Second):
		t.Fatal("mock server did not print its port")
	}
	return nil
}

func (m *mock) verify(t *testing.T) {
	t.Helper()
	resp, err := http.Get(m.URL + "/__mock/verify")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct {
		OK        bool     `json:"ok"`
		Errors    []string `json:"errors"`
		Remaining int      `json:"remaining"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if !v.OK {
		t.Fatalf("mock server verify failed: %v (remaining %d)", v.Errors, v.Remaining)
	}
}

// env is what a scenario flow gets: the mock's URL, the canary inputs, and a sink for every text
// the SDK produced (errors, string and debug forms, JSON) for the leak check.
type env struct {
	t      *testing.T
	ctx    context.Context
	url    string
	canary canary
	texts  []string
}

// see records every printable form of v.
func (e *env) see(vs ...any) {
	for _, v := range vs {
		if v == nil {
			continue
		}
		if err, ok := v.(error); ok {
			e.texts = append(e.texts, err.Error(), fmt.Sprintf("%v|%+v|%#v|%s", err, err, err, err))
			var lerr *locksmith.Error
			if errors.As(err, &lerr) {
				e.texts = append(e.texts, fmt.Sprintf("%#v", *lerr))
			}
			continue
		}
		e.texts = append(e.texts, fmt.Sprintf("%v|%+v|%#v|%s", v, v, v, v))
		if data, err := json.Marshal(v); err == nil {
			e.texts = append(e.texts, string(data))
		} else {
			e.texts = append(e.texts, err.Error())
		}
	}
}

func (e *env) agent(opts ...locksmith.AgentOption) *locksmith.AgentClient {
	e.t.Helper()
	all := append([]locksmith.AgentOption{
		locksmith.WithControlPlaneURL(e.url),
		locksmith.WithGatewayURL(e.url),
	}, opts...)
	c, err := locksmith.NewAgentClient(all...)
	if err != nil {
		e.t.Fatal(err)
	}
	e.see(c)
	return c
}

func (e *env) enrolledAgent() *locksmith.AgentClient {
	return e.agent(locksmith.WithEnrollmentSecret(e.canary.Values["enrollment_secret"]))
}

func (e *env) management(opts ...locksmith.ManagementOption) *locksmith.ManagementClient {
	e.t.Helper()
	all := append([]locksmith.ManagementOption{locksmith.WithPersonToken(e.canary.Values["person_token"])}, opts...)
	c, err := locksmith.NewManagementClient(e.url, all...)
	if err != nil {
		e.t.Fatal(err)
	}
	e.see(c)
	return c
}

func mustErr(t *testing.T, err error) *locksmith.Error {
	t.Helper()
	var lerr *locksmith.Error
	if !errors.As(err, &lerr) {
		t.Fatalf("want *locksmith.Error, got %T: %v", err, err)
	}
	return lerr
}

// flows maps each scenario's name to what the SDK does in it. Every file in fixtures/scenarios must
// have one.
var flows = map[string]func(e *env){
	"agent-relay": func(e *env) {
		c := e.enrolledAgent()
		grants, err := c.ListGrants(e.ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(grants)
		if len(grants.Grants) != 1 || grants.Grants[0].SecretName != "OPENAI_API_KEY" || grants.Grants[0].CurrentVersion == nil {
			e.t.Fatalf("grants = %+v", grants)
		}
		g := grants.Grants[0]
		resp, err := c.Relay(e.ctx, locksmith.RelayRequest{
			SecretID: g.SecretId,
			Version:  *g.CurrentVersion,
			Method:   "POST",
			URL:      "https://api.openai.com/v1/chat/completions",
			Headers:  []locksmith.Header{{Name: "content-type", Value: "application/json"}},
			Body:     []byte(`{"model":"x"}`),
		})
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(resp)
		if resp.Status != 200 || string(resp.Body) != `{"id":"chatcmpl-1","key":"[REDACTED]"}` || resp.Header("Content-Type") != "application/json" {
			e.t.Fatalf("relay response = %+v (body %q)", resp, resp.Body)
		}
		e.see(c)
	},
	"agent-token-refresh": func(e *env) {
		c := e.enrolledAgent()
		// The first token lives 30 seconds: the first call uses it, the second exchanges again.
		for range 2 {
			grants, err := c.ListGrants(e.ctx)
			if err != nil {
				e.t.Fatal(err)
			}
			e.see(grants, c)
			if len(grants.Grants) != 0 {
				e.t.Fatalf("grants = %+v", grants)
			}
		}
	},
	"aws-credentials": func(e *env) {
		c := e.enrolledAgent()
		creds, err := c.AWSCredentials(e.ctx, locksmith.AWSCredentialsRequest{
			RoleARN:      "arn:aws:iam::000000000000:role/deploy",
			DurationSecs: 900,
		})
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(creds, *creds)
		if creds.Version != 1 || creds.AccessKeyID != "ASIAEXAMPLE" ||
			creds.SecretAccessKey() != e.canary.Values["aws_secret"] || creds.SessionToken() != e.canary.Values["aws_session"] ||
			!creds.Expiration.Equal(time.Date(2099, 1, 1, 0, 15, 0, 0, time.UTC)) {
			e.t.Fatalf("credentials = %v", creds)
		}
		raw, err := creds.CredentialProcessJSON()
		if err != nil {
			e.t.Fatal(err)
		}
		var cp map[string]any
		if err := json.Unmarshal(raw, &cp); err != nil || cp["SecretAccessKey"] != e.canary.Values["aws_secret"] || cp["Version"] != float64(1) {
			e.t.Fatalf("credential_process JSON is wrong (err %v)", err)
		}
		// raw is meant to hold the secret, so it is not passed to e.see.
	},
	"enrollment-refused": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.ListGrants(e.ctx)
		e.see(err, c)
		lerr := mustErr(e.t, err)
		if lerr.Status != 401 || lerr.Title != "Unauthorized" || lerr.Detail != "invalid enrollment secret" {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"gateway-unauthenticated": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.ListGrants(e.ctx)
		e.see(err, c)
		lerr := mustErr(e.t, err)
		if lerr.Status != 401 || lerr.Slug != "unauthenticated" || lerr.RequestID != "req-401" {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"management-org-header": func(e *env) {
		mc := e.management(locksmith.WithOrg("org_team"))
		r, err := mc.GetAgentWithResponse(e.ctx, "agt_a")
		if err != nil {
			e.t.Fatal(err)
		}
		if r.JSON200 == nil || r.JSON200.Id != "agt_a" {
			e.t.Fatalf("agent = %+v", r.JSON200)
		}
		e.see(r.JSON200, mc)
	},
	"management-paging": func(e *env) {
		mc := e.management()
		limit := int32(2)
		agents, err := locksmith.Collect(e.ctx, func(ctx context.Context, cursor *string) ([]management.Agent, *string, error) {
			r, err := mc.ListAgentsWithResponse(ctx, &management.ListAgentsParams{Limit: &limit, Cursor: cursor})
			if err != nil {
				return nil, nil, err
			}
			e.see(r.JSON200)
			return r.JSON200.Items, r.JSON200.Next, nil
		})
		if err != nil {
			e.t.Fatal(err)
		}
		var ids []string
		for _, a := range agents {
			ids = append(ids, a.Id)
		}
		if strings.Join(ids, ",") != "agt_a,agt_b,agt_c" {
			e.t.Fatalf("agents = %v", ids)
		}
		e.see(agents, mc)
	},
	"management-problem": func(e *env) {
		mc := e.management()
		_, err := mc.GetAgentWithResponse(e.ctx, "agt_missing")
		e.see(err, mc)
		lerr := mustErr(e.t, err)
		if lerr.Status != 404 || lerr.Title != "Not Found" || lerr.Detail != "no such agent" {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"relay-binary": func(e *env) {
		c := e.enrolledAgent()
		resp, err := c.Relay(e.ctx, locksmith.RelayRequest{
			SecretID: mustUUID(e.t, "0190d8a4-0000-7000-8000-000000000001"),
			Version:  3,
			Method:   "GET",
			URL:      "https://api.openai.com/v1/files/file-1/content",
		})
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(resp, c)
		if resp.Status != 404 || string(resp.Body) != "\x00\x01\x02\xff" || resp.Header("content-type") != "application/octet-stream" {
			e.t.Fatalf("relay response = %+v", resp)
		}
	},
	"relay-refused": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.Relay(e.ctx, locksmith.RelayRequest{
			SecretID: mustUUID(e.t, "0190d8a4-0000-7000-8000-000000000001"),
			Version:  3,
			Method:   "GET",
			URL:      "https://api.openai.com/v1/models",
		})
		e.see(err, c)
		lerr := mustErr(e.t, err)
		if lerr.Status != 403 || lerr.Slug != "no_grant" || lerr.RequestID != "req-403" {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"token-rejected": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.ListGrants(e.ctx)
		e.see(err)
		if lerr := mustErr(e.t, err); lerr.Status != 401 {
			e.t.Fatalf("error = %#v", *lerr)
		}
		// The refused token was dropped, so this call exchanges again.
		if _, err := c.ListGrants(e.ctx); err != nil {
			e.t.Fatal(err)
		}
	},
	"redirect-refused": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.ListGrants(e.ctx)
		e.see(err)
		if lerr := mustErr(e.t, err); lerr.Status != 307 {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"bad-request-reason": func(e *env) {
		c := e.enrolledAgent()
		_, err := c.AWSCredentials(e.ctx, locksmith.AWSCredentialsRequest{RoleARN: "not-an-arn"})
		e.see(err)
		lerr := mustErr(e.t, err)
		if lerr.Status != 400 || lerr.Slug != "bad_request" || lerr.Reason != "role_arn" || lerr.RequestID != "req-400" {
			e.t.Fatalf("error = %#v", *lerr)
		}
	},
	"mcp-upstreams": func(e *env) {
		c := e.enrolledAgent()
		names, err := c.ListMCPUpstreams(e.ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(names)
		if strings.Join(names, ",") != "github,linear" {
			e.t.Fatalf("upstreams = %v", names)
		}
	},
	"kms-encrypt": func(e *env) {
		c := e.enrolledAgent()
		kms, plaintext, order := c.KMS(), []byte(e.canary.Values["kms_plaintext"]), []byte("order=42")
		sealed, err := kms.Encrypt(e.ctx, "kms_orders", plaintext, order)
		if err != nil {
			e.t.Fatal(err)
		}
		opened, err := kms.Decrypt(e.ctx, "kms_orders", sealed.Ciphertext, order)
		if err != nil {
			e.t.Fatal(err)
		}
		if string(opened.Plaintext) != string(plaintext) || sealed.KeyVersion != 1 {
			e.t.Fatal("decrypt did not give the plaintext back")
		}
		moved, err := kms.ReEncrypt(e.ctx, "kms_orders", sealed.Ciphertext, order, []byte("order=43"))
		if err != nil {
			e.t.Fatal(err)
		}
		if moved.KeyVersion != 2 || moved.SourceKeyVersion != 1 {
			e.t.Fatalf("re-encrypted = %+v", moved)
		}
		key, err := kms.GenerateDataKey(e.ctx, "kms_orders", nil)
		if err != nil {
			e.t.Fatal(err)
		}
		if string(key.Plaintext) != e.canary.Values["kms_data_key"] || len(key.Ciphertext) == 0 {
			e.t.Fatal("wrong data key")
		}
		e.see(kms, sealed, opened, *opened, moved, key, *key)
	},
	"kms-sign": func(e *env) {
		kms, message := e.enrolledAgent().KMS(), []byte("release-1.2.3")
		signed, err := kms.Sign(e.ctx, "kms_orders", message)
		if err != nil {
			e.t.Fatal(err)
		}
		if ok, err := kms.Verify(e.ctx, "kms_orders", message, signed.Signature); err != nil || !ok {
			e.t.Fatalf("verify = %v, %v", ok, err)
		}
		mac, err := kms.GenerateMAC(e.ctx, "kms_orders", message)
		if err != nil {
			e.t.Fatal(err)
		}
		// A MAC that does not check out is an answer, not an error.
		if ok, err := kms.VerifyMAC(e.ctx, "kms_orders", message, mac.MAC); err != nil || ok {
			e.t.Fatalf("verify MAC = %v, %v", ok, err)
		}
		e.see(signed, mac)
	},
	"workload-token": func(e *env) {
		c := e.agent(locksmith.WithWorkloadToken("lsw_ci_deploy", e.canary.Values["oidc_token"]))
		grants, err := c.ListGrants(e.ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		e.see(grants, c)
		if len(grants.Grants) != 1 {
			e.t.Fatalf("grants = %+v", grants)
		}
	},
}

func mustUUID(t *testing.T, s string) locksmith.UUID {
	t.Helper()
	var u locksmith.UUID
	if err := u.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return u
}

func scenarioFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fixturesDir, "scenarios", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no scenarios found (%v)", err)
	}
	sort.Strings(files)
	return files
}

// runScenario runs one scenario against a fresh mock server, checks the mock's verify, and
// returns every text the SDK produced.
func runScenario(t *testing.T, file string) []string {
	t.Helper()
	var sc struct {
		Name string `json:"name"`
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	flow, ok := flows[sc.Name]
	if !ok {
		t.Fatalf("scenario %q has no Go flow; add one to flows", sc.Name)
	}
	m := startMock(t, file)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e := &env{t: t, ctx: ctx, url: m.URL, canary: loadCanary(t)}
	flow(e)
	m.verify(t)
	return e.texts
}

// TestScenarios runs every scenario in fixtures/scenarios against the mock server, and checks that
// no canary value appears in any error message, or in the string, Go-syntax or JSON form of any
// returned object or client.
func TestScenarios(t *testing.T) {
	c := loadCanary(t)
	for _, file := range scenarioFiles(t) {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".json"), func(t *testing.T) {
			t.Parallel()
			texts := runScenario(t, file)
			if len(texts) == 0 {
				t.Fatal("the flow recorded nothing to check")
			}
			for _, text := range texts {
				for name, value := range c.Values {
					if strings.Contains(text, value) {
						t.Errorf("canary %s leaked into SDK output", name)
					}
				}
			}
		})
	}
}
