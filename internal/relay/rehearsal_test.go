package relay

import (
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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Route the production clients only to these TLS servers. Never fall back to
// DNS, a proxy, or an external service if either client changes its origin.
type rehearsalHosts map[string]*httptest.Server

func (hosts rehearsalHosts) RoundTrip(r *http.Request) (*http.Response, error) {
	local := hosts[r.URL.Host]
	if local == nil || r.URL.Scheme != "https" || r.Host != r.URL.Host {
		return nil, errors.New("unexpected provider origin")
	}
	req := r.Clone(r.Context())
	req.URL.Host = local.Listener.Addr().String()
	return local.Client().Transport.RoundTrip(req)
}

func validApprovalToken(auth string, key *ecdsa.PublicKey, scope string) bool {
	token, ok := strings.CutPrefix(auth, "Bearer ")
	parts := strings.Split(token, ".")
	if !ok || len(parts) != 3 {
		return false
	}
	decode := base64.RawURLEncoding.DecodeString
	signature, err := decode(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || len(signature) != 64 || !ecdsa.Verify(key, digest[:],
		new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return false
	}

	var header struct{ Alg, Kid, Typ string }
	var claims struct {
		Iss, Aud string
		Iat, Exp int64
		Scope    []string
	}
	head, err := decode(parts[0])
	if err != nil || json.Unmarshal(head, &header) != nil || header.Alg != "ES256" ||
		header.Typ != "JWT" || header.Kid != "sample-key" {
		return false
	}
	body, err := decode(parts[1])
	now := time.Now().Unix()
	return err == nil && json.Unmarshal(body, &claims) == nil &&
		claims.Iss == "sample-issuer" && claims.Aud == "appstoreconnect-v1" &&
		claims.Exp-claims.Iat == 120 && claims.Iat <= now && now < claims.Exp &&
		len(claims.Scope) == 1 && claims.Scope[0] == scope
}

func deliverApproval(t *testing.T, config, dir, body, sig string, want int) {
	t.Helper()
	listeners, err := Load(config)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(listeners, dir)
	if err != nil {
		t.Fatal(err)
	}
	receiver := httptest.NewTLSServer(handler)
	defer receiver.Close()
	req, err := http.NewRequest(http.MethodPost, receiver.URL+endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Apple-Signature", sig)
	resp, err := receiver.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("webhook returned %d, want %d", resp.StatusCode, want)
	}
}

// Run serially because both production clients use http.DefaultTransport.
func TestApprovalRehearsal(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	config := encodedListeners("[" + strings.Replace(sampleListenerJSON, "c2FtcGxl", base64.StdEncoding.EncodeToString(private), 1) + "]")
	const lookup = "GET /v1/appStoreVersions/aaaa1111-2222-4333-8444-555555555555?include=app,build"
	const version = `{"data":{"type":"appStoreVersions","id":"aaaa1111-2222-4333-8444-555555555555",
		"attributes":{"versionString":"1.2.3","platform":"IOS","appVersionState":"PENDING_DEVELOPER_RELEASE"},
		"relationships":{"app":{"data":{"type":"apps","id":"100"}},"build":{"data":{"type":"builds","id":"build-1"}}}}}`
	const pin = `{"uuid":"sample-resource","git_repository":"sample-repo","build_pack":"dockerfile",
		"git_commit_sha":"1234567890123456789012345678901234567890","settings":{"is_auto_deploy_enabled":false}}`
	const queued = `{"deployments":[{"resource_uuid":"sample-resource","deployment_uuid":"sample-run"}]}`

	for _, tc := range []struct {
		name, secondPin, reply, receipt string
		status, calls                   int
	}{
		{"approved", pin, queued, "queued", 202, 4},
		{"pin changed", strings.Replace(pin, "12345678", "abcdef12", 1), queued, "review", 502, 3},
		{"unconfirmed queue", pin, "{}", "review", 502, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var calls atomic.Int32
			apple := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 || r.Method+" "+r.RequestURI != lookup ||
					!validApprovalToken(r.Header.Get("Authorization"), &key.PublicKey, lookup) {
					t.Error("unexpected Apple lookup, signature or scope")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				io.WriteString(w, version)
			}))
			defer apple.Close()
			coolify := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				step := calls.Add(1)
				if r.Header.Get("Authorization") != "Bearer sample-token" {
					t.Error("unexpected Coolify credentials")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.Method + " " + r.RequestURI {
				case "GET /api/v1/applications/sample-resource":
					if step == 2 {
						io.WriteString(w, pin)
						return
					}
					if step == 3 {
						io.WriteString(w, tc.secondPin)
						return
					}
				case "POST /api/v1/deploy?uuid=sample-resource":
					if step == 4 && tc.calls == 4 {
						io.WriteString(w, tc.reply)
						return
					}
				}
				t.Errorf("unexpected Coolify request at step %d", step)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer coolify.Close()

			old := http.DefaultTransport
			http.DefaultTransport = rehearsalHosts{"api.appstoreconnect.apple.com": apple, "deploy.example.invalid": coolify}
			defer func() { http.DefaultTransport = old }()

			deliverApproval(t, config, dir, approval+" ", signed(approval), 401)
			deliverApproval(t, config, dir, approval, signed(approval), tc.status)
			// A new receiver and event ID share only the durable receipt directory.
			replay := strings.Replace(approval, "99991111", "99992222", 1)
			deliverApproval(t, config, dir, replay, signed(replay), 204)

			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 || int(calls.Load()) != tc.calls {
				t.Fatalf("got %d receipts and %d provider calls, want one receipt and %d calls", len(files), calls.Load(), tc.calls)
			}
			data, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
			if err != nil || !strings.Contains(string(data), " reserved\n") || !strings.HasSuffix(string(data), " "+tc.receipt+"\n") {
				t.Fatalf("expected a reservation followed by %s", tc.receipt)
			}
			t.Logf("TLS rehearsal: Apple=1 pin checks=2 deploy requests=%d receipt=%s replay=204", tc.calls-3, tc.receipt)
		})
	}
}
