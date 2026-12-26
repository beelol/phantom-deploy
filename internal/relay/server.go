package relay

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/beelol/phantom-deploy/appstoreconnect"
	"github.com/beelol/phantom-deploy/appstoreconnect/approvalwebhook"
	"github.com/beelol/phantom-deploy/internal/coolify"
)

type server struct {
	listeners map[string]Listener
	dir       string
	confirm   func(context.Context, appstoreconnect.Credentials, appstoreconnect.Candidate) (bool, error)
	verify    func(coolify.Target, context.Context) error
	dispatch  func(coolify.Target, context.Context) error
}

func New(listeners map[string]Listener, dir string) (http.Handler, error) {
	if err := checkDirectory(dir); err != nil {
		return nil, errors.New("receipt directory unavailable")
	}
	listeners, err := routeListeners(listeners, dir)
	if err != nil {
		return nil, err
	}
	s := server{listeners, dir, appstoreconnect.Confirm, coolify.Target.VerifyPin, coolify.Target.Deploy}
	return s.routes(), nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /webhooks/appstoreconnect/{alias}/approval", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(s.receive(w, r))
	})
	return mux
}

func (s *server) receive(w http.ResponseWriter, r *http.Request) int {
	listener, ok := s.listeners[r.PathValue("alias")]
	if !ok {
		return http.StatusNotFound
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return http.StatusRequestEntityTooLarge
	}
	sig := r.Header.Values("X-Apple-Signature")
	if len(sig) != 1 || !approvalwebhook.Verify([]byte(listener.Secret), body, sig[0]) {
		return http.StatusUnauthorized
	}

	event, err := approvalwebhook.Parse(body)
	if errors.Is(err, approvalwebhook.ErrUnsupportedType) {
		return http.StatusNoContent
	}
	if err != nil {
		return http.StatusBadRequest
	}
	if event.IsTest() {
		log.Print("verified delivery test")
		return http.StatusNoContent
	}
	release := listener.Release
	if !event.IsApproval() || release == nil || release.Candidate.VersionID != event.VersionID {
		return http.StatusNoContent
	}

	// Finish a verified callback even if the sender closes the HTTP connection.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	return s.promote(ctx, release)
}

func (s *server) promote(ctx context.Context, r *Release) int {
	name := receiptName(r)
	path := filepath.Join(s.dir, name)
	if _, err := os.Stat(path); err == nil {
		return http.StatusNoContent
	} else if !os.IsNotExist(err) {
		return http.StatusServiceUnavailable
	}

	approved, err := s.confirm(ctx, r.credentials(), r.Candidate)
	if err != nil {
		log.Print("submission lookup unavailable")
		return http.StatusServiceUnavailable
	}
	if !approved {
		return http.StatusNoContent
	}
	if s.verify(r.Target, ctx) != nil {
		log.Print("deployment pin unconfirmed")
		return http.StatusServiceUnavailable
	}

	claimed, err := reserve(path)
	if err != nil {
		log.Printf("receipt unavailable, reconcile %s", name)
		return http.StatusServiceUnavailable
	}
	if !claimed {
		return http.StatusNoContent
	}

	if s.dispatch(r.Target, ctx) != nil {
		_ = record(path, "review")
		log.Printf("dispatch unconfirmed, reconcile %s", name)
		return http.StatusBadGateway
	}
	if record(path, "queued") != nil {
		log.Printf("queue receipt incomplete, reconcile %s", name)
		return http.StatusInternalServerError
	}
	log.Printf("queued %s", name)
	return http.StatusAccepted
}
