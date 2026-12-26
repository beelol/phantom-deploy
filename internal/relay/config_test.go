package relay

import (
	"encoding/base64"
	"strings"
	"testing"
)

const sampleListenerJSON = `{
    "alias":"sample-app",
    "webhook_secret":"sample-signing-secret-0000000001",
    "release":{
        "candidate":{
            "app_id":"100", "version_id":"aaaa1111-2222-4333-8444-555555555555",
            "version":"1.2.3", "platform":"IOS", "build_id":"build-1"
        },
        "issuer_id":"sample-issuer", "key_id":"sample-key", "private_key_base64":"c2FtcGxl",
        "coolify":{
            "base_url":"https://deploy.example.invalid", "token":"sample-token",
            "uuid":"sample-resource", "commit":"1234567890123456789012345678901234567890"
        }
    }
}`

func encodedListeners(raw string) string {
	return base64.StdEncoding.EncodeToString([]byte(raw))
}

func TestLoadListeners(t *testing.T) {
	for _, encoded := range []string{"", encodedListeners("[]")} {
		listeners, err := Load(encoded)
		if err != nil || listeners == nil || len(listeners) != 0 {
			t.Fatal("empty configuration should start without listeners")
		}
	}

	const passive = `{"alias":"check-only","webhook_secret":"sample-signing-secret-0000000002"}`
	listeners, err := Load(encodedListeners("[" + passive + "," + sampleListenerJSON + "]"))
	if err != nil {
		t.Fatal(err)
	}
	check, ok := listeners["check-only"]
	if len(listeners) != 2 || !ok || check.Release != nil {
		t.Fatal("delivery-only listener should have no deployment target")
	}
	r := listeners["sample-app"].Release
	if r == nil || r.Candidate.BuildID != "build-1" || r.Target.UUID != "sample-resource" {
		t.Fatal("release listener missing the pinned build or target")
	}
	creds := r.credentials()
	if creds.IssuerID != "sample-issuer" || creds.KeyID != "sample-key" || string(creds.PrivateKey) != "sample" {
		t.Fatal("incorrect credential mapping")
	}
}

func TestLoadRejectsInvalidListeners(t *testing.T) {
	replace := func(old, replacement string) string {
		return "[" + strings.Replace(sampleListenerJSON, old, replacement, 1) + "]"
	}
	second := strings.NewReplacer("sample-app", "another", "0000000001", "0000000002", "aaaa1111", "AAAA1111").Replace(sampleListenerJSON)
	for name, raw := range map[string]string{
		"null":                 "null",
		"object":               sampleListenerJSON,
		"trailing JSON":        "[] []",
		"unrecognized field":   replace("key_id", "key_name"),
		"invalid alias":        replace("sample-app", "Invalid/name"),
		"short secret":         replace("sample-signing-secret-0000000001", "  short  "),
		"empty app ID":         replace(`"100"`, `""`),
		"invalid version ID":   replace("aaaa1111", "xyz"),
		"missing version":      replace("1.2.3", ""),
		"missing platform":     replace("IOS", ""),
		"missing build":        replace("build-1", ""),
		"missing issuer":       replace("sample-issuer", ""),
		"missing key ID":       replace("sample-key", ""),
		"empty key":            replace("c2FtcGxl", ""),
		"invalid key encoding": replace("c2FtcGxl", "!"),
		"invalid target":       replace("https://", "http://"),
		"repeated alias":       "[" + sampleListenerJSON + `,{"alias":"sample-app","webhook_secret":"sample-signing-secret-0000000002"}]`,
		"repeated secret":      "[" + sampleListenerJSON + `,{"alias":"another","webhook_secret":"sample-signing-secret-0000000001"}]`,
		"repeated version":     "[" + sampleListenerJSON + "," + second + "]",
	} {
		t.Run(name, func(t *testing.T) {
			listeners, err := Load(encodedListeners(raw))
			if err == nil || listeners != nil {
				t.Fatal("invalid configuration must reject the entire listener set")
			}
			if strings.Contains(err.Error(), "sample-") {
				t.Fatal("configuration error disclosed listener values")
			}
		})
	}
	if _, err := Load("!"); err == nil {
		t.Fatal("accepted invalid runtime secret encoding")
	}
}
