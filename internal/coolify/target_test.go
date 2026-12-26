package coolify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	commit = "0123456789abcdef0123456789abcdef01234567"
	app    = `{"uuid":"worker","git_repository":"repo","git_commit_sha":"` + commit + `","build_pack":"dockerfile","settings":{"is_auto_deploy_enabled":false}}`
	queued = `{"deployments":[{"resource_uuid":"worker","deployment_uuid":"run-1"}]}`
)

func target() Target {
	return Target{BaseURL: "https://deploy.example.org/", Token: "test-only", UUID: "worker", Commit: commit}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestInvalidTargetCannotSendCredentials(t *testing.T) {
	neverSend := transportFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent request with invalid target")
		return nil, nil
	})
	for _, mutate := range []func(*Target){
		func(x *Target) { x.BaseURL = "http://deploy.example.org" },
		func(x *Target) { x.BaseURL = "https://user@deploy.example.org" },
		func(x *Target) { x.BaseURL = "https://deploy.example.org/api/v1" },
		func(x *Target) { x.BaseURL = "https://deploy.example.org?query" },
		func(x *Target) { x.BaseURL = "https://deploy.example.org#fragment" },
		func(x *Target) { x.BaseURL = "https://deploy.example.org:65536" },
		func(x *Target) { x.Token = "" },
		func(x *Target) { x.Token = "invalid\r\n" },
		func(x *Target) { x.UUID = "worker,other" },
		func(x *Target) { x.UUID = "worker&force=true" },
		func(x *Target) { x.UUID = "../other" },
		func(x *Target) { x.Commit = "HEAD" },
		func(x *Target) { x.Commit = commit[:12] },
		func(x *Target) { x.Commit = strings.Repeat("0", 40) },
	} {
		x := target()
		mutate(&x)
		if err := x.deploy(context.Background(), neverSend); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}

func TestDeployRechecksPinnedTarget(t *testing.T) {
	x := target()
	count := 0
	rt := transportFunc(func(req *http.Request) (*http.Response, error) {
		count++
		if req.Header.Get("Authorization") != "Bearer "+x.Token || req.Header.Get("Accept") != "application/json" {
			t.Fatal("missing request headers")
		}
		switch count {
		case 1, 2:
			if req.Method != "GET" || req.URL.String() != x.BaseURL+"api/v1/applications/worker" {
				t.Fatal("wrong lookup")
			}
			return response(200, app), nil
		case 3:
			if req.Method != "POST" || req.URL.String() != x.BaseURL+"api/v1/deploy?uuid=worker" {
				t.Fatal("wrong trigger")
			}
			return response(200, queued), nil
		default:
			t.Fatal("unexpected extra request")
			return nil, nil
		}
	})
	if err := x.verifyPin(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if err := x.deploy(context.Background(), rt); err != nil || count != 3 {
		t.Fatalf("expected one deployment after two lookups, got %d requests and %v", count, err)
	}
}

func TestRejectsChangesBeforeDispatch(t *testing.T) {
	for _, body := range []string{
		strings.Replace(app, "worker", "other", 1),
		strings.Replace(app, commit, "HEAD", 1),
		strings.Replace(app, commit, strings.Repeat("a", 40), 1),
		strings.Replace(app, "dockerfile", "dockerimage", 1),
		strings.Replace(app, "repo\"", "\"", 1),
		strings.Replace(app, "false", "true", 1),
		strings.Replace(app, "false", "null", 1),
		strings.Replace(app, "settings", "missing", 1),
		strings.Replace(app, "{", `{"dockerfile":"inline",`, 1),
		"{}", app + "{}", app + strings.Repeat(" ", 1<<20),
	} {
		count := 0
		rt := transportFunc(func(req *http.Request) (*http.Response, error) {
			count++
			if req.Method != "GET" {
				t.Fatal("sent POST after pin mismatch")
			}
			if count == 1 {
				return response(200, app), nil
			}
			return response(200, body), nil
		})
		x := target()
		if err := x.verifyPin(context.Background(), rt); err != nil {
			t.Fatal(err)
		}
		if err := x.deploy(context.Background(), rt); err == nil {
			t.Fatal("accepted unsafe target")
		}
	}
}

func TestUncertainResultStopsWithoutRedirectOrRetry(t *testing.T) {
	x := target()
	redirect := response(307, "")
	redirect.Header.Set("Location", "https://other.example.org/")
	for _, reply := range []*http.Response{
		nil, redirect, response(403, x.Token), response(503, queued), response(200, x.Token),
		response(200, "{}"), response(200, strings.Replace(queued, "worker", "other", 1)),
		response(200, strings.Replace(queued, "run-1", "", 1)),
		response(200, strings.Replace(queued, "]", ",{}]", 1)),
	} {
		count := 0
		rt := transportFunc(func(req *http.Request) (*http.Response, error) {
			count++
			if count == 1 {
				return response(200, app), nil
			}
			if reply == nil {
				return nil, errors.New(x.Token)
			}
			return reply, nil
		})
		err := x.deploy(context.Background(), rt)
		if err == nil || strings.Contains(err.Error(), x.Token) || count != 2 {
			t.Fatal("expected a single attempt and a sanitized error")
		}
	}
}
