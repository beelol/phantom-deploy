package approvalwebhook

import (
	"strings"
	"testing"
)

const (
	eventID   = "11111111-1111-4111-8111-111111111111"
	versionID = "22222222-2222-4222-8222-222222222222"
	ping      = `{"data":{"type":"webhookPingCreated","id":"11111111-1111-4111-8111-111111111111","version":1}}`
	change    = `{
		"data":{
			"type":"appStoreVersionAppVersionStateUpdated",
			"id":"11111111-1111-4111-8111-111111111111",
			"version":1,
			"attributes":{
				"oldValue":"IN_REVIEW",
				"newValue":"PENDING_DEVELOPER_RELEASE",
				"timestamp":"2030-01-01T00:00:00Z"
			},
			"relationships":{
				"instance":{"data":{"type":"appStoreVersions","id":"22222222-2222-4222-8222-222222222222"}}
			}
		}
	}`
)

func TestVerify(t *testing.T) {
	// Independent OpenSSL digest of the synthetic ping, with no trailing newline.
	const secret = "synthetic-fixture"
	const signature = "hmacsha256=13d5d2f99061121e8d8b8dadb08f158091468d7f2d6af9eac1633ea7eeca00a2"
	tests := []struct {
		name, key, body, header string
		want                    bool
	}{
		{"exact bytes", secret, ping, signature, true},
		{"empty key", "", ping, signature, false},
		{"wrong key", secret + "x", ping, signature, false},
		{"changed whitespace", secret, ping + "\n", signature, false},
		{"different payload", secret, change, signature, false},
		{"missing header", secret, ping, "", false},
		{"wrong prefix", secret, ping, strings.TrimPrefix(signature, "hmac"), false},
		{"nonhex", secret, ping, signature[:len(signature)-1] + "g", false},
		{"wrong digest", secret, ping, signature[:len(signature)-1] + "b", false},
		{"short digest", secret, ping, signature[:len(signature)-2], false},
		{"joined values", secret, ping, signature + "," + signature, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Verify([]byte(tt.key), []byte(tt.body), tt.header); got != tt.want {
				t.Fatalf("Verify = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestParseApproval(t *testing.T) {
	got, err := Parse([]byte(change))
	want := Event{ID: eventID, Type: VersionStateUpdated, VersionID: versionID, State: PendingDeveloperRelease}
	if err != nil || got != want || !got.IsApproval() || got.IsTest() {
		t.Fatalf("unexpected result %#v, %v", got, err)
	}
}

func TestOtherStatesNeverApprove(t *testing.T) {
	for _, state := range []string{"ACCEPTED", "REJECTED", "PENDING_APPLE_RELEASE", "READY_FOR_DISTRIBUTION", "NEW_STATE"} {
		body := strings.Replace(change, PendingDeveloperRelease, state, 1)
		got, err := Parse([]byte(body))
		if err != nil || got.State != state || got.IsApproval() || got.IsTest() {
			t.Errorf("%s returned %#v, %v", state, got, err)
		}
	}
}

func TestPingCannotApprove(t *testing.T) {
	for _, body := range []string{ping, strings.Replace(change, VersionStateUpdated, PingCreated, 1)} {
		got, err := Parse([]byte(body))
		want := Event{ID: eventID, Type: PingCreated}
		if err != nil || got != want || !got.IsTest() || got.IsApproval() {
			t.Fatalf("unexpected result %#v, %v", got, err)
		}
	}
}

func TestParseRejectsOtherEventTypes(t *testing.T) {
	for _, kind := range []string{"webhookPings", "APP_STORE_VERSION_APP_VERSION_STATE_UPDATED", "buildUploadStateUpdated"} {
		got, err := Parse([]byte(strings.Replace(change, VersionStateUpdated, kind, 1)))
		if got != (Event{}) || err != ErrUnsupportedType {
			t.Errorf("%s returned %#v, %v", kind, got, err)
		}
	}
}

func TestParseRejectsInvalidEvents(t *testing.T) {
	tests := map[string]string{
		"empty":                     "",
		"no data":                   "{}",
		"concatenated":              change + ping,
		"missing version":           strings.Replace(change, `"version":1,`, "", 1),
		"future schema":             strings.Replace(change, `"version":1`, `"version":2`, 1),
		"bad event id":              strings.Replace(change, eventID, "../invalid", 1),
		"bad ping id":               strings.Replace(ping, eventID, "", 1),
		"missing relationship":      strings.Replace(change, "instance", "other", 1),
		"wrong resource":            strings.Replace(change, "appStoreVersions", "apps", 1),
		"wrong version id":          strings.Replace(change, versionID, "12345", 1),
		"zero version id":           strings.Replace(change, versionID, "00000000-0000-0000-0000-000000000000", 1),
		"version id path":           strings.Replace(change, versionID, versionID+"/build", 1),
		"empty state":               strings.Replace(change, PendingDeveloperRelease, "", 1),
		"mixed case state":          strings.Replace(change, PendingDeveloperRelease, "Rejected", 1),
		"trailing state whitespace": strings.Replace(change, PendingDeveloperRelease, PendingDeveloperRelease+" ", 1),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := Parse([]byte(body))
			if got != (Event{}) || err != ErrInvalidEvent {
				t.Fatalf("unexpected result %#v, %v", got, err)
			}
		})
	}
}
