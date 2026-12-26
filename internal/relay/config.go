// Package relay binds signed App Store Connect notifications to sealed releases.
package relay

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/beelol/phantom-deploy/appstoreconnect"
	"github.com/beelol/phantom-deploy/appstoreconnect/approvalwebhook"
	"github.com/beelol/phantom-deploy/internal/coolify"
)

// A listener without a release can verify Apple delivery without deploying.
type Listener struct {
	Alias   string   `json:"alias"`
	Secret  string   `json:"webhook_secret"`
	Release *Release `json:"release,omitempty"`
}

type Release struct {
	Candidate  appstoreconnect.Candidate `json:"candidate"`
	IssuerID   string                    `json:"issuer_id"`
	KeyID      string                    `json:"key_id"`
	PrivateKey []byte                    `json:"private_key_base64"`
	Target     coolify.Target            `json:"coolify"`
}

var validAlias = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)

func Load(encoded string) (map[string]Listener, error) {
	listeners := make(map[string]Listener)
	if encoded == "" {
		return listeners, nil
	}

	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid runtime secret encoding")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var input []Listener
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input == nil {
		return nil, errors.New("expected a JSON array of listeners")
	}

	secrets := map[string]bool{}
	versions := map[string]bool{}
	for _, listener := range input {
		if !validAlias.MatchString(listener.Alias) || len(strings.TrimSpace(listener.Secret)) < 32 || secrets[listener.Secret] || listeners[listener.Alias].Alias != "" {
			return nil, errors.New("invalid or repeated listener alias or signing secret")
		}
		if r := listener.Release; r != nil {
			id := strings.ToLower(r.Candidate.VersionID)
			if versions[id] || !validRelease(r) {
				return nil, errors.New("invalid or repeated release configuration")
			}
			versions[id] = true
		}
		listeners[listener.Alias] = listener
		secrets[listener.Secret] = true
	}
	return listeners, nil
}

func validRelease(r *Release) bool {
	c := r.Candidate
	return c.AppID != "" && approvalwebhook.IsValidID(c.VersionID) && c.BuildID != "" && c.Platform != "" && c.Version != "" &&
		r.KeyID != "" && r.IssuerID != "" && len(r.PrivateKey) > 0 && r.Target.Validate() == nil
}

func (r *Release) credentials() appstoreconnect.Credentials {
	return appstoreconnect.Credentials{IssuerID: r.IssuerID, KeyID: r.KeyID, PrivateKey: r.PrivateKey}
}

// A delivery-only installation has no Coolify network dependency.
func routeListeners(listeners map[string]Listener, dir string) (map[string]Listener, error) {
	var route *coolify.Route
	bound := make(map[string]Listener, len(listeners))
	for alias, l := range listeners {
		if l.Release != nil {
			if route == nil {
				var err error
				route, err = coolify.LoadRoute(dir)
				if err != nil || route == nil {
					return listeners, err
				}
			}
			release := *l.Release
			if err := route.Bind(&release.Target); err != nil {
				return nil, err
			}
			l.Release = &release
		}
		bound[alias] = l
	}
	return bound, nil
}
