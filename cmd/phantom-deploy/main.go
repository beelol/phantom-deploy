package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/beelol/phantom-deploy/internal/coolify"
	"github.com/beelol/phantom-deploy/internal/relay"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if !healthy() {
			os.Exit(1)
		}
		return
	}

	dir := os.Getenv("PHANTOM_STATE_DIR")
	if dir == "" {
		dir = "/var/lib/phantom-deploy"
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-pin" {
		if len(os.Args) != 2 || coolify.VerifyPrivatePin(context.Background(), dir, os.Stdin) != nil {
			fmt.Fprintln(os.Stderr, "pin verification failed")
			os.Exit(1)
		}
		fmt.Println("pin verified")
		return
	}

	listeners, err := relay.Load(os.Getenv("PHANTOM_APPS_B64"))
	if err != nil {
		log.Fatal(err)
	}
	handler, err := relay.New(listeners, dir)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("starting with %d listeners", len(listeners))
	if err := serve(handler); err != nil {
		log.Fatal(err)
	}
}

func serve(handler http.Handler) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := http.Server{
		Addr: ":8080", Handler: handler, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		return server.Shutdown(drain)
	}
}

// The minimal runtime image has no shell or HTTP client.
func healthy() bool {
	client := http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get("http://127.0.0.1:8080/healthz")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
