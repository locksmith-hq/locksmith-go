package locksmith_test

// What the scenario tests run on: the canary values, the mock server and the sink for the leak check.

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
	"testing"
	"time"

	locksmith "github.com/locksmith-hq/locksmith-go"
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
	for _, k := range []string{"enrollment_secret", "agent_token", "agent_token_2", "person_token", "oidc_token", "aws_secret", "aws_session", "gcp_token", "kms_plaintext", "kms_data_key"} {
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
