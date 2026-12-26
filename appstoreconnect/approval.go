// Package appstoreconnect confirms a pinned release against Apple's current state.
package appstoreconnect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Candidate identifies one operator-approved submission. BuildID is Apple's
// build resource ID, distinct from the CFBundleVersion build number.
type Candidate struct {
	AppID     string `json:"app_id"`
	VersionID string `json:"version_id"`
	Version   string `json:"version"`
	Platform  string `json:"platform"`
	BuildID   string `json:"build_id"`
}

// Credentials holds a team API key with read access to the submission.
type Credentials struct {
	IssuerID   string
	KeyID      string
	PrivateKey []byte `json:"-"` // PEM-encoded PKCS#8 (.p8)
}

var versionID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Confirm makes one lookup after an authenticated webhook. A false result
// without an error means this exact submission isn't awaiting manual release.
func Confirm(ctx context.Context, creds Credentials, candidate Candidate) (bool, error) {
	return confirm(ctx, creds, candidate, http.DefaultTransport)
}

func confirm(ctx context.Context, creds Credentials, candidate Candidate, transport http.RoundTripper) (bool, error) {
	if !versionID.MatchString(candidate.VersionID) || strings.TrimSpace(candidate.AppID) == "" ||
		strings.TrimSpace(candidate.Version) == "" || strings.TrimSpace(candidate.Platform) == "" ||
		strings.TrimSpace(candidate.BuildID) == "" {
		return false, errors.New("app store connect: invalid candidate")
	}

	path := "/v1/appStoreVersions/" + candidate.VersionID + "?include=app,build"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.appstoreconnect.apple.com"+path, nil)
	if err != nil {
		return false, errors.New("app store connect: invalid request")
	}
	token, err := teamToken(creds, "GET "+path)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	client := http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, errors.New("app store connect: lookup failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("app store connect: lookup returned HTTP %d", resp.StatusCode)
	}
	return matchesSubmission(resp.Body, candidate)
}

type relationship struct {
	Data struct{ Type, ID string }
}

func matchesSubmission(body io.Reader, candidate Candidate) (bool, error) {
	var response struct {
		Data struct {
			Type, ID      string
			Attributes    struct{ VersionString, Platform, AppVersionState string }
			Relationships struct{ App, Build relationship }
		}
	}
	const maxSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(body, maxSize+1))
	if err != nil || len(data) > maxSize || json.Unmarshal(data, &response) != nil {
		return false, errors.New("app store connect: invalid response")
	}

	version := response.Data
	app := version.Relationships.App.Data
	build := version.Relationships.Build.Data
	return version.Type == "appStoreVersions" && version.ID == candidate.VersionID &&
		app.Type == "apps" && app.ID == candidate.AppID &&
		build.Type == "builds" && build.ID == candidate.BuildID &&
		version.Attributes.Platform == candidate.Platform &&
		version.Attributes.VersionString == candidate.Version &&
		version.Attributes.AppVersionState == "PENDING_DEVELOPER_RELEASE", nil
}

func teamToken(creds Credentials, scope string) (string, error) {
	invalid := errors.New("app store connect: invalid team credentials")
	block, rest := pem.Decode(creds.PrivateKey)
	if strings.TrimSpace(creds.KeyID) == "" || strings.TrimSpace(creds.IssuerID) == "" ||
		block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return "", invalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", invalid
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return "", invalid
	}

	now := time.Now()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": creds.KeyID, "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss": creds.IssuerID, "aud": "appstoreconnect-v1", "scope": []string{scope},
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
	})
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", errors.New("app store connect: signing failed")
	}
	// ES256 uses fixed-width R and S concatenated in that order.
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + encode(signature[:]), nil
}
