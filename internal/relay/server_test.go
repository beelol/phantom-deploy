package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/beelol/phantom-deploy/appstoreconnect"
	"github.com/beelol/phantom-deploy/internal/coolify"
)

const endpoint = "/webhooks/appstoreconnect/sample-app/approval"
const approval = `{"data":{"id":"99991111-2222-4333-8444-555555555555","version":1,"type":"appStoreVersionAppVersionStateUpdated","attributes":{"newValue":"PENDING_DEVELOPER_RELEASE"},"relationships":{"instance":{"data":{"type":"appStoreVersions","id":"aaaa1111-2222-4333-8444-555555555555"}}}}}`
const ping = `{"data":{"id":"99991111-2222-4333-8444-555555555555","version":1,"type":"webhookPingCreated"}}`

func harness(t *testing.T, dir string) *server {
	t.Helper()
	config, err := Load(encodedListeners("[" + sampleListenerJSON + "]"))
	if err != nil {
		t.Fatal(err)
	}
	return &server{
		listeners: config, dir: dir,
		confirm: func(context.Context, appstoreconnect.Credentials, appstoreconnect.Candidate) (bool, error) {
			return true, nil
		},
		verify:   func(coolify.Target, context.Context) error { return nil },
		dispatch: func(coolify.Target, context.Context) error { return nil },
	}
}

func send(h http.Handler, url, body string, signatures ...string) int {
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", url, bytes.NewBufferString(body))
	for _, sig := range signatures {
		req.Header.Add("X-Apple-Signature", sig)
	}
	h.ServeHTTP(w, req)
	return w.Code
}

func signed(body string) string {
	mac := hmac.New(sha256.New, []byte("sample-signing-secret-0000000001"))
	mac.Write([]byte(body))
	return "hmacsha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestPrivateRouteOnlyBindsMatchingReleases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coolify-route.json")
	listeners := harness(t, dir).listeners
	original := listeners["sample-app"].Release.Target
	save := func(origin string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"origin":"`+origin+`","ipv4":"10.0.0.1"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	save(original.BaseURL)
	bound, err := routeListeners(listeners, dir)
	if err != nil || bound["sample-app"].Release.Target == original || listeners["sample-app"].Release.Target != original {
		t.Fatal("expected a bound target on a private copy")
	}
	save(original.BaseURL + ":8443")
	if _, err := New(listeners, dir); err == nil {
		t.Fatal("accepted a mismatched Coolify port")
	}
	save("invalid")
	if _, err := New(listeners, dir); err == nil {
		t.Fatal("invalid route must not permit a public fallback")
	}
	l := listeners["sample-app"]
	l.Release = nil
	listeners[l.Alias] = l
	h, err := New(listeners, dir)
	if err != nil || send(h, endpoint, ping, signed(ping)) != http.StatusNoContent {
		t.Fatal("delivery-only listener should not require a private route")
	}
}

func TestReceiverBoundaries(t *testing.T) {
	s := harness(t, t.TempDir())
	s.confirm = func(context.Context, appstoreconnect.Credentials, appstoreconnect.Candidate) (bool, error) {
		t.Fatal("unexpected remote lookup")
		return false, nil
	}
	h := s.routes()
	tests := []struct {
		url, body string
		sig       []string
		status    int
	}{
		{"/webhooks/appstoreconnect/unknown/approval", approval, nil, 404},
		{endpoint, approval, nil, 401},
		{endpoint, approval, []string{signed(approval), signed(approval)}, 401},
		{endpoint, approval + " ", []string{signed(approval)}, 401},
		{endpoint, strings.Repeat("x", 65537), nil, 413},
		{endpoint, "{", []string{signed("{")}, 400},
		{endpoint, ping, []string{signed(ping)}, 204},
	}
	for _, tc := range tests {
		if status := send(h, tc.url, tc.body, tc.sig...); status != tc.status {
			t.Fatalf("got %d, want %d", status, tc.status)
		}
	}
	for _, body := range []string{strings.Replace(approval, "PENDING_DEVELOPER_RELEASE", "IN_REVIEW", 1), strings.Replace(approval, "aaaa1111", "bbbb1111", 1)} {
		if send(h, endpoint, body, signed(body)) != 204 {
			t.Fatal("expected ignored event")
		}
	}
	l := s.listeners["sample-app"]
	l.Release = nil
	s.listeners[l.Alias] = l
	if send(h, endpoint, approval, signed(approval)) != 204 {
		t.Fatal("delivery-only mode")
	}
}

func TestRepeatedApproval(t *testing.T) {
	s := harness(t, t.TempDir())
	var dispatches atomic.Int32
	s.dispatch = func(coolify.Target, context.Context) error { dispatches.Add(1); return nil }
	h := s.routes()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if status := send(h, endpoint, approval, signed(approval)); status != 202 && status != 204 {
				t.Errorf("unexpected status %d", status)
			}
		}()
	}
	wg.Wait()
	if dispatches.Load() != 1 {
		t.Fatal("expected one dispatch")
	}
	restarted := harness(t, s.dir)
	different := strings.Replace(approval, "99991111", "99992222", 1)
	if send(restarted.routes(), endpoint, different, signed(different)) != 204 {
		t.Fatal("accepted duplicate on restart")
	}
}

func TestFailureBeforeAndAfterReservation(t *testing.T) {
	s := harness(t, t.TempDir())
	h := s.routes()
	deliver := func() int { return send(h, endpoint, approval, signed(approval)) }
	unavailable := errors.New("unavailable")
	confirm := s.confirm
	s.confirm = func(context.Context, appstoreconnect.Credentials, appstoreconnect.Candidate) (bool, error) {
		return false, unavailable
	}
	if deliver() != 503 {
		t.Fatal("lookup should be retryable")
	}
	s.confirm = func(context.Context, appstoreconnect.Credentials, appstoreconnect.Candidate) (bool, error) {
		return false, nil
	}
	if deliver() != 204 {
		t.Fatal("mismatched submission")
	}
	s.confirm = confirm
	verify := s.verify
	s.verify = func(coolify.Target, context.Context) error { return unavailable }
	if deliver() != 503 {
		t.Fatal("unconfirmed pin")
	}
	s.verify = verify
	s.dispatch = func(coolify.Target, context.Context) error { return unavailable }
	if deliver() != 502 || deliver() != 204 {
		t.Fatal("ambiguous dispatch should be held")
	}
	contents, err := os.ReadFile(filepath.Join(s.dir, receiptName(s.listeners["sample-app"].Release)))
	if err != nil || !strings.Contains(string(contents), "review") {
		t.Fatal("missing review receipt")
	}
}

func TestEmptyService(t *testing.T) {
	dir := t.TempDir()
	h, err := New(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("accepted unavailable state path")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 || send(h, endpoint, approval, signed(approval)) != 404 {
		t.Fatal("unexpected empty service behavior")
	}
}
