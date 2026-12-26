package relay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beelol/phantom-deploy/appstoreconnect"
)

func TestReceiptIdentity(t *testing.T) {
	r := Release{Candidate: appstoreconnect.Candidate{AppID: "app", VersionID: "version", BuildID: "build"}}
	name := receiptName(&r)
	r.Target.Commit = strings.Repeat("f", 40)
	r.KeyID = "rotated"
	r.Candidate.VersionID = strings.ToUpper(r.Candidate.VersionID)
	if receiptName(&r) != name {
		t.Fatal("configuration changes must preserve a submission's receipt")
	}
	for _, field := range []*string{&r.Candidate.AppID, &r.Candidate.VersionID, &r.Candidate.BuildID} {
		original := *field
		*field = "other"
		if receiptName(&r) == name {
			t.Error("different submission reused an existing receipt")
		}
		*field = original
	}
}

func TestConcurrentReservationsPersist(t *testing.T) {
	dir := t.TempDir()
	if err := checkDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sample.receipt")
	const workers = 32
	type outcome struct {
		reserved bool
		err      error
	}
	start := make(chan struct{})
	results := make(chan outcome, workers)
	for range workers {
		go func() {
			<-start
			ok, err := reserve(path)
			results <- outcome{ok, err}
		}()
	}
	close(start)

	winners := 0
	for range workers {
		res := <-results
		if res.err != nil {
			t.Error(res.err)
		}
		if res.reserved {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("expected one reservation, got %d", winners)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("receipt missing or accessible to other users")
	}
	assertReceipt(t, path, "reserved")
	if err := record(path, "queued"); err != nil {
		t.Fatal(err)
	}
	assertReceipt(t, path, "reserved", "queued")
}

func assertReceipt(t *testing.T, path string, statuses ...string) {
	t.Helper()
	if ok, err := reserve(path); err != nil || ok {
		t.Fatal("a stored receipt must block further reservations")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != len(statuses) {
		t.Fatal("unexpected number of receipt entries")
	}
	for i, line := range lines {
		stamp, status, _ := strings.Cut(line, " ")
		if _, err := time.Parse(time.RFC3339, stamp); err != nil || status != statuses[i] {
			t.Error("incorrect receipt timestamp or status")
		}
	}
}

func TestReceiptStorageErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	if checkDirectory(dir) == nil {
		t.Fatal("missing receipt directory accepted")
	}
	path := filepath.Join(dir, "sample.receipt")
	if ok, err := reserve(path); ok || err == nil {
		t.Fatal("failed reservation must block deployment and report a storage error")
	}
	if err := record(filepath.Join(t.TempDir(), "unreserved.receipt"), "queued"); err == nil {
		t.Fatal("record must not create an unreserved receipt")
	}
}
