package appstoreconnect

import (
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
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

var pinned = Candidate{AppID: "200", VersionID: "version-id", Version: "1.2.3", Platform: "IOS", BuildID: "build-id"}

const approved = `{"data":{
	"type":"appStoreVersions","id":"version-id",
	"attributes":{"versionString":"1.2.3","platform":"IOS","appVersionState":"PENDING_DEVELOPER_RELEASE"},
	"relationships":{
		"app":{"data":{"type":"apps","id":"200"}},
		"build":{"data":{"type":"builds","id":"build-id"}}
	}
}}`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testKey(t *testing.T, curve elliptic.Curve) (Credentials, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return Credentials{
		KeyID: "key", IssuerID: "issuer",
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	}, &key.PublicKey
}

func TestConfirmPinnedSubmission(t *testing.T) {
	creds, pub := testKey(t, elliptic.P256())
	calls := 0
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		const path = "/v1/appStoreVersions/version-id?include=app,build"
		if req.Method != "GET" || req.URL.String() != "https://api.appstoreconnect.apple.com"+path {
			t.Fatal("unexpected Apple request")
		}
		if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Fatal("missing lookup timeout")
		}
		checkToken(t, req.Header.Get("Authorization"), pub, "GET "+path)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(approved))}, nil
	})
	ok, err := confirm(context.Background(), creds, pinned, transport)
	if !ok || err != nil || calls != 1 {
		t.Fatalf("approved=%t err=%v calls=%d", ok, err, calls)
	}
}

func checkToken(t *testing.T, auth string, pub *ecdsa.PublicKey, scope string) {
	t.Helper()
	token, ok := strings.CutPrefix(auth, "Bearer ")
	parts := strings.Split(token, ".")
	if !ok || len(parts) != 3 {
		t.Fatal("expected bearer JWT")
	}
	decode := base64.RawURLEncoding.DecodeString
	header, _ := decode(parts[0])
	var h struct{ Alg, Kid, Typ string }
	if json.Unmarshal(header, &h) != nil || h.Alg != "ES256" || h.Kid != "key" || h.Typ != "JWT" {
		t.Fatal("invalid JWT header")
	}
	payload, _ := decode(parts[1])
	var claims struct {
		Iss, Aud string
		Iat, Exp int64
		Scope    []string
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Iss != "issuer" || claims.Aud != "appstoreconnect-v1" ||
		claims.Exp-claims.Iat != 120 || claims.Exp <= time.Now().Unix() || claims.Iat > time.Now().Unix() ||
		len(claims.Scope) != 1 || claims.Scope[0] != scope {
		t.Fatal("invalid JWT claims")
	}
	sig, err := decode(parts[2])
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || len(sig) != 64 || !ecdsa.Verify(pub, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("invalid ES256 signature")
	}
}

func TestRejectMismatchedSubmission(t *testing.T) {
	for _, pair := range [][2]string{
		{"version-id", "other-version"}, {"appStoreVersions", "builds"},
		{"200", "201"}, {"apps", "builds"}, {"build-id", "other-build"}, {"builds", "apps"},
		{"1.2.3", "1.2.4"}, {"IOS", "MAC_OS"}, {"appVersionState", "appStoreState"},
		{"PENDING_DEVELOPER_RELEASE", "IN_REVIEW"}, {"PENDING_DEVELOPER_RELEASE", "READY_FOR_DISTRIBUTION"},
		{`{"type":"builds","id":"build-id"}`, "null"},
	} {
		body := strings.Replace(approved, pair[0], pair[1], 1)
		ok, err := matchesSubmission(strings.NewReader(body), pinned)
		if ok || err != nil {
			t.Errorf("expected mismatch for %s", pair[0])
		}
	}
}

func TestLookupFailures(t *testing.T) {
	creds, _ := testKey(t, elliptic.P256())
	for _, tc := range []struct {
		status int
		body   string
	}{
		{0, "private-error"}, {302, approved}, {401, "private-error"}, {503, approved},
		{200, "private-error"}, {200, approved + "{}"}, {200, approved + strings.Repeat(" ", 1<<20)},
	} {
		calls := 0
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if tc.status == 0 {
				return nil, errors.New(tc.body)
			}
			return &http.Response{
				StatusCode: tc.status,
				Header:     http.Header{"Location": {"https://example.invalid/"}},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}, nil
		})
		ok, err := confirm(context.Background(), creds, pinned, rt)
		if ok || err == nil || calls != 1 || strings.Contains(err.Error(), "private-error") {
			t.Errorf("failure handling for status %d", tc.status)
		}
	}
}

func TestInvalidConfiguration(t *testing.T) {
	valid, _ := testKey(t, elliptic.P256())
	wrongCurve, _ := testKey(t, elliptic.P384())
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("configuration error must prevent network access")
		return nil, nil
	})
	for _, creds := range []Credentials{{}, {IssuerID: "issuer", KeyID: "key", PrivateKey: []byte("invalid")}, wrongCurve} {
		if ok, err := confirm(context.Background(), creds, pinned, rt); ok || err == nil {
			t.Error("invalid credentials accepted")
		}
	}
	for _, id := range []string{"", "..", "/other", "id?query", "id#fragment"} {
		candidate := pinned
		candidate.VersionID = id
		if ok, err := confirm(context.Background(), valid, candidate, rt); ok || err == nil {
			t.Error("invalid version ID accepted")
		}
	}
}
