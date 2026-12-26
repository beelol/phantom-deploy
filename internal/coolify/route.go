package coolify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Route overrides the TCP destination for one Coolify origin only.
type Route struct {
	origin    string
	transport *http.Transport
}

var (
	errRoute = errors.New("coolify: invalid private route")
	dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// LoadRoute returns nil only when the optional file is absent.
func LoadRoute(dir string) (*Route, error) {
	path := filepath.Join(dir, "coolify-route.json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return nil, errRoute
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errRoute
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errRoute
	}

	var origin, ipv4 string
	if !readFields(f, map[string]*string{"origin": &origin, "ipv4": &ipv4}) {
		return nil, errRoute
	}
	ip, err := netip.ParseAddr(ipv4)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return nil, errRoute
	}
	return privateRoute(origin, ip)
}

func privateRoute(origin string, ip netip.Addr) (*Route, error) {
	u, err := parseOrigin(origin)
	if err != nil || len(u.Hostname()) > 253 || net.ParseIP(u.Hostname()) != nil {
		return nil, errRoute
	}
	for _, label := range strings.Split(u.Hostname(), ".") {
		if !dnsLabel.MatchString(label) {
			return nil, errRoute
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	expected := net.JoinHostPort(u.Hostname(), port)
	destination := net.JoinHostPort(ip.String(), port)

	// Leave the request URL, Host, SNI and CA verification to net/http.
	// A dedicated transport avoids environment proxies and public DNS.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != expected || network != "tcp" {
				return nil, errRoute
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", destination)
		},
	}
	return &Route{origin: strings.TrimSuffix(origin, "/"), transport: transport}, nil
}

func (r *Route) Bind(t *Target) error {
	if r == nil || r.transport == nil {
		return errRoute
	}
	t.route = r
	return t.Validate()
}

// VerifyPrivatePin is the read-only CLI path. Never accept a target in argv.
func VerifyPrivatePin(ctx context.Context, dir string, input io.Reader) error {
	route, err := LoadRoute(dir)
	if err != nil || route == nil {
		return errRoute
	}
	return route.verifyPin(ctx, input)
}

func (route *Route) verifyPin(ctx context.Context, input io.Reader) error {
	var target Target
	if !readFields(input, map[string]*string{
		"base_url": &target.BaseURL, "token": &target.Token, "uuid": &target.UUID, "commit": &target.Commit,
	}) {
		return errors.New("coolify: invalid pin input")
	}
	if err := route.Bind(&target); err != nil {
		return err
	}
	return target.VerifyPin(ctx)
}

// Each expected key must appear exactly once. Reject extra data and unknown keys.
func readFields(input io.Reader, fields map[string]*string) bool {
	limited := &io.LimitedReader{R: input, N: 16 << 10}
	decoder := json.NewDecoder(limited)
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] == nil || decoder.Decode(fields[name]) != nil || *fields[name] == "" {
			return false
		}
		delete(fields, name)
	}
	tok, err := decoder.Token()
	return err == nil && tok == json.Delim('}') && len(fields) == 0 &&
		decoder.Decode(new(any)) == io.EOF && limited.N > 0
}
