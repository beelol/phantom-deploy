package coolify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const routeJSON = `{"origin":"https://job.invalid:8443","ipv4":"10.0.0.1"}`

func TestPrivateRouteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coolify-route.json")
	if route, err := LoadRoute(dir); route != nil || err != nil {
		t.Fatal("route should be optional for the server")
	}
	if VerifyPrivatePin(context.Background(), dir, strings.NewReader("{}")) == nil {
		t.Fatal("CLI must require a route")
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoute(dir); err == nil {
		t.Fatal("broken symlink treated as absent")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "null", "{}", routeJSON + "{}", routeJSON + strings.Repeat(" ", 1<<14),
		`{"ipv4":"10.0.0.1",` + routeJSON[1:], `{"extra":true,` + routeJSON[1:],
		strings.ReplaceAll(routeJSON, "origin", "Origin"),
		strings.ReplaceAll(routeJSON, "https:", "http:"),
		strings.ReplaceAll(routeJSON, "job.invalid", "user@job.invalid"),
		strings.ReplaceAll(routeJSON, "job.invalid", "job..invalid"),
		strings.ReplaceAll(routeJSON, ":8443", ":65536"),
		strings.ReplaceAll(routeJSON, ":8443", "/path"),
		strings.ReplaceAll(routeJSON, "10.0.0.1", "127.0.0.1"),
		strings.ReplaceAll(routeJSON, "10.0.0.1", "192.0.2.1"),
		strings.ReplaceAll(routeJSON, "10.0.0.1", "fd00::1"),
		strings.ReplaceAll(routeJSON, "10.0.0.1", "10.0.0.1:443"),
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRoute(dir); err == nil {
			t.Fatal("accepted invalid route")
		}
	}
	if err := os.WriteFile(path, []byte(routeJSON), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := LoadRoute(dir)
	if err != nil || r.transport.Proxy != nil || r.transport.TLSClientConfig != nil {
		t.Fatal("expected a private transport with default CA verification")
	}
	x := target()
	x.BaseURL = r.origin + "/"
	if err := r.Bind(&x); err != nil || x.transport() != r.transport {
		t.Fatal("route missing on target")
	}
	for _, other := range []string{"https://job.invalid", "https://another.invalid:8443"} {
		x.BaseURL = other
		if x.Validate() == nil {
			t.Fatal("bound origin changed")
		}
	}
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"job.invalid"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestPrivateTransportPreservesOriginAndVerifiesTLS(t *testing.T) {
	var calls atomic.Int32
	var host string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "job.invalid" || r.Host != host ||
			r.Header.Get("Authorization") != "Bearer test-only" {
			t.Error("unexpected SNI, Host or authorization")
		}
		switch calls.Add(1) {
		case 1, 2:
			if r.Method != http.MethodGet || r.RequestURI != "/api/v1/applications/worker" {
				t.Error("expected pin read")
			}
			w.Write([]byte(app))
		case 3:
			if r.Method != http.MethodPost || r.RequestURI != "/api/v1/deploy?uuid=worker" {
				t.Error("expected deploy")
			}
			w.Write([]byte(queued))
		case 4:
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
		default:
			t.Error("unexpected request")
		}
	}))
	host = "job.invalid:" + strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	srv.StartTLS()
	defer srv.Close()
	x := target()
	bind := func(host string, roots *x509.CertPool) *Route {
		t.Helper()
		x.BaseURL = "https://" + host
		// Production requires RFC1918 addresses. Keep all dial tests on loopback.
		r, err := privateRoute(x.BaseURL, netip.MustParseAddr("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		r.transport.TLSClientConfig = &tls.Config{RootCAs: roots}
		if err := r.Bind(&x); err != nil {
			t.Fatal(err)
		}
		return r
	}
	ctx := context.Background()
	bind(host, x509.NewCertPool())
	if x.VerifyPin(ctx) == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	bind(strings.ReplaceAll(host, "job.invalid", "wrong.invalid"), roots)
	if x.VerifyPin(ctx) == nil {
		t.Fatal("certificate for the wrong host accepted")
	}
	r := bind(host, roots)
	body, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", string(body) + "{}", `{"token":"x",` + string(body[1:]), `{"extra":"x",` + string(body[1:])} {
		if r.verifyPin(ctx, strings.NewReader(bad)) == nil {
			t.Fatal("accepted ambiguous CLI input")
		}
	}
	if err := r.verifyPin(ctx, strings.NewReader(string(body))); err != nil || calls.Load() != 1 {
		t.Fatal("CLI must only read the pin")
	}
	if err := x.Deploy(ctx); err != nil || calls.Load() != 3 {
		t.Fatal("private dispatch failed")
	}
	if err := x.VerifyPin(ctx); err == nil || calls.Load() != 4 {
		t.Fatal("followed redirect")
	}
}
