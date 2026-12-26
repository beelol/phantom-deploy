// Package coolify queues a deployment of a preconfigured application.
package coolify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Target is operator configuration. Never populate these values from a webhook.
type Target struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
	UUID    string `json:"uuid"`
	Commit  string `json:"commit"`
	route   *Route
}

var (
	idPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Validate requires an HTTPS origin, a single resource and a full Git commit.
func (t Target) Validate() error {
	if _, err := parseOrigin(t.BaseURL); err != nil {
		return err
	}
	if t.route != nil && t.route.origin != strings.TrimSuffix(t.BaseURL, "/") {
		return errors.New("coolify: private route origin mismatch")
	}
	if !idPattern.MatchString(t.UUID) || !shaPattern.MatchString(t.Commit) || t.Commit == strings.Repeat("0", 40) {
		return errors.New("coolify: invalid application or commit")
	}
	if t.Token == "" || strings.IndexFunc(t.Token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return errors.New("coolify: invalid token")
	}
	return nil
}

func parseOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return nil, errors.New("coolify: expected an HTTPS origin")
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return nil, errors.New("coolify: invalid port")
		}
	}
	return u, nil
}

func (t Target) transport() http.RoundTripper {
	if t.route != nil {
		return t.route.transport
	}
	return http.DefaultTransport
}

// VerifyPin checks that the application can only build the intended source.
func (t Target) VerifyPin(ctx context.Context) error {
	return t.verifyPin(ctx, t.transport())
}

func (t Target) verifyPin(ctx context.Context, transport http.RoundTripper) error {
	if err := t.Validate(); err != nil {
		return err
	}
	var app struct {
		UUID       string `json:"uuid"`
		Repository string `json:"git_repository"`
		Commit     string `json:"git_commit_sha"`
		BuildPack  string `json:"build_pack"`
		Dockerfile string `json:"dockerfile"`
		Settings   struct {
			AutoDeploy *bool `json:"is_auto_deploy_enabled"`
		} `json:"settings"`
	}
	if err := t.request(ctx, transport, http.MethodGet, "/applications/"+t.UUID, &app); err != nil {
		return err
	}
	if app.UUID != t.UUID || app.Commit != t.Commit || app.BuildPack != "dockerfile" ||
		strings.TrimSpace(app.Repository) == "" || app.Dockerfile != "" ||
		app.Settings.AutoDeploy == nil || *app.Settings.AutoDeploy {
		return errors.New("coolify: application must be a pinned Git Dockerfile with automatic deploys disabled")
	}
	return nil
}

// Deploy rechecks the pin just before enqueueing. Coolify accepts only a UUID,
// so the operator must keep the target configuration frozen through deployment.
// An error after sending the POST requires reconciliation before any retry.
func (t Target) Deploy(ctx context.Context) error {
	return t.deploy(ctx, t.transport())
}

func (t Target) deploy(ctx context.Context, transport http.RoundTripper) error {
	if err := t.verifyPin(ctx, transport); err != nil {
		return err
	}
	var result struct {
		Deployments []struct {
			Resource   string `json:"resource_uuid"`
			Deployment string `json:"deployment_uuid"`
		} `json:"deployments"`
	}
	if err := t.request(ctx, transport, http.MethodPost, "/deploy?uuid="+t.UUID, &result); err != nil {
		return err
	}
	if len(result.Deployments) != 1 || result.Deployments[0].Resource != t.UUID ||
		!idPattern.MatchString(result.Deployments[0].Deployment) {
		return errors.New("coolify: missing or mismatched deployment receipt")
	}
	return nil
}

func (t Target) request(ctx context.Context, transport http.RoundTripper, method, path string, result any) error {
	endpoint := strings.TrimSuffix(t.BaseURL, "/") + "/api/v1" + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return errors.New("coolify: invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+t.Token)
	req.Header.Set("Accept", "application/json")
	client := http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("coolify: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("coolify: unexpected HTTP status %d", resp.StatusCode)
	}
	const maxSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(data) > maxSize || json.Unmarshal(data, result) != nil {
		return errors.New("coolify: invalid response")
	}
	return nil
}
