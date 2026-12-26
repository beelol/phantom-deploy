// Package approvalwebhook verifies and parses App Store Connect notifications
// for app version state changes and webhook delivery tests.
//
// See https://developer.apple.com/documentation/appstoreconnectapi/configuring-webhook-notifications
package approvalwebhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

const (
	VersionStateUpdated     = "appStoreVersionAppVersionStateUpdated"
	PingCreated             = "webhookPingCreated"
	PendingDeveloperRelease = "PENDING_DEVELOPER_RELEASE"
)

var (
	ErrUnsupportedType = errors.New("unsupported App Store Connect notification type")
	ErrInvalidEvent    = errors.New("invalid App Store Connect notification")

	uuidPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	statePattern = regexp.MustCompile(`^[A-Z]+(_[A-Z]+)*$`)
)

// Verify authenticates the exact request bytes against one X-Apple-Signature
// value. Reject multiple header values and limit the body size before calling.
func Verify(secret, body []byte, signature string) bool {
	digest, ok := strings.CutPrefix(signature, "hmacsha256=")
	if !ok || len(digest) != 2*sha256.Size || len(secret) == 0 || len(body) == 0 {
		return false
	}
	expected, err := hex.DecodeString(digest)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), expected)
}

// IsValidID checks the nonzero UUID format used by event and version IDs.
func IsValidID(id string) bool {
	return id != "00000000-0000-0000-0000-000000000000" && uuidPattern.MatchString(id)
}

// Event identifies a notification and, for version changes, the affected
// App Store version resource. VersionID is distinct from the app or build ID.
type Event struct {
	ID        string
	VersionID string
	State     string
	Type      string
}

// IsApproval recognizes manual release readiness. The receiver must still
// check the planned version, current build and prior handling of this event.
func (e Event) IsApproval() bool {
	return e.Type == VersionStateUpdated && e.State == PendingDeveloperRelease &&
		IsValidID(e.ID) && IsValidID(e.VersionID)
}

// IsTest identifies an inbound test ping. Pings never carry a release target.
func (e Event) IsTest() bool {
	return e.Type == PingCreated
}

// Parse decodes one v1 notification. Authenticate body with Verify first.
func Parse(body []byte) (Event, error) {
	var payload struct {
		Data struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Version    int    `json:"version"`
			Attributes struct {
				NewValue string `json:"newValue"`
			} `json:"attributes"`
			Relationships struct {
				Instance struct {
					Data struct {
						ID   string `json:"id"`
						Type string `json:"type"`
					} `json:"data"`
				} `json:"instance"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Event{}, ErrInvalidEvent
	}
	data := payload.Data
	if data.Version != 1 || data.Type == "" || !IsValidID(data.ID) {
		return Event{}, ErrInvalidEvent
	}

	event := Event{ID: data.ID, Type: data.Type}
	switch data.Type {
	case PingCreated:
		return event, nil
	case VersionStateUpdated:
		resource := data.Relationships.Instance.Data
		state := data.Attributes.NewValue
		if resource.Type != "appStoreVersions" || !IsValidID(resource.ID) ||
			len(state) > 64 || !statePattern.MatchString(state) {
			return Event{}, ErrInvalidEvent
		}
		event.VersionID = resource.ID
		event.State = state
		return event, nil
	default:
		return Event{}, ErrUnsupportedType
	}
}
