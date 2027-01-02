package locksmith_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	locksmith "github.com/locksmith-hq/locksmith-go"
)

func TestManagementClientReadsTheAPIKeyFromTheEnvironment(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	defer srv.Close()
	t.Setenv(locksmith.EnvAPIKey, "lsuk_from-env")
	for want, opts := range map[string][]locksmith.ManagementOption{
		"Bearer lsuk_from-env": nil,
		"Bearer lssk_given":    {locksmith.WithAPIKey("lssk_given")},
		"Bearer person":        {locksmith.WithPersonToken("person")},
	} {
		mc, err := locksmith.NewManagementClient(srv.URL, opts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mc.ListAgentsWithResponse(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("sent %q, want %q", got, want)
		}
		if s := fmt.Sprintf("%v %+v %#v", mc, mc, mc); strings.Contains(s, "lsuk_") || strings.Contains(s, "lssk_") {
			t.Error("the client prints the key")
		}
	}
	// An empty token given on purpose is a mistake, not a reason to sign in as someone else.
	if _, err := locksmith.NewManagementClient(srv.URL, locksmith.WithPersonToken("")); err == nil {
		t.Error("an empty token fell back to the environment")
	}
}

func TestManagementClientNeedsToken(t *testing.T) {
	t.Setenv(locksmith.EnvAPIKey, "")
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

func TestPagingStopsWhenAskedTo(t *testing.T) {
	next, pages := "n", 0
	fetch := func(context.Context, *string) ([]int, *string, error) {
		pages++
		return []int{1, 2}, &next, nil
	}
	for range locksmith.All(context.Background(), fetch) {
		break
	}
	if pages != 1 {
		t.Fatalf("%d pages were fetched after the loop stopped", pages)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := locksmith.Collect(ctx, fetch); !errors.Is(err, context.Canceled) || pages != 1 {
		t.Fatalf("err = %v after %d pages", err, pages)
	}
	broken := errors.New("page two failed")
	got, err := locksmith.Collect(context.Background(), func(_ context.Context, cursor *string) ([]int, *string, error) {
		if cursor != nil {
			return nil, nil, broken
		}
		return []int{1}, &next, nil
	})
	if !errors.Is(err, broken) || !slices.Equal(got, []int{1}) {
		t.Fatalf("got %v, err %v", got, err)
	}
}
