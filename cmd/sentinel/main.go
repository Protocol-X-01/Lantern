package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mirage/internal/sentinel"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	cfg, err := sentinel.ConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("MIRAGE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	policy := sentinel.New(cfg, os.Stdout)
	srv := &http.Server{Addr: addr, Handler: policy.Handler(), ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("sentinel listening on %s mode=%s threshold=%d", addr, func() string {
		if cfg.Enforce {
			return "enforce"
		}
		return "shadow"
	}(), cfg.Threshold)
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- srv.ListenAndServe() }()
	stop, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	select {
	case err = <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-stop.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(ctx)
		if shutdownErr != nil {
			_ = srv.Close()
		}
		<-serverErrors
		if err := policy.ShutdownAudit(ctx); err != nil || shutdownErr != nil {
			os.Exit(1)
		}
	}
}

func healthcheck() int {
	client := http.Client{Timeout: time.Second}
	resp, err := client.Get("http://127.0.0.1:8080/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return 1
	}
	return 0
}
