package main

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	if len(os.Args) >= 2 && os.Args[1] == "verify-audit" {
		os.Exit(verifyAudit(os.Args[2:]))
	}
	cfg, err := sentinel.ConfigFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("MIRAGE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	out, closer, err := auditSink(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if closer != nil {
		defer closer.Close()
	}
	policy := sentinel.New(cfg, out)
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

func auditSink(cfg sentinel.Config) (io.Writer, io.Closer, error) {
	if cfg.AuditPath == "" {
		return os.Stdout, nil, nil
	}
	f, err := os.OpenFile(cfg.AuditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("MIRAGE_AUDIT_PATH: %w", err)
	}
	// The retained file is authoritative. Stdout remains an operational copy.
	return retainedAuditSink{file: f, stdout: os.Stdout}, f, nil
}

type retainedAuditSink struct {
	file   io.Writer
	stdout io.Writer
}

func (s retainedAuditSink) Write(p []byte) (int, error) {
	n, err := s.file.Write(p)
	if err != nil {
		return n, err
	}
	_, _ = s.stdout.Write(p)
	return n, nil
}

func verifyAudit(args []string) int {
	var r io.Reader = os.Stdin
	if len(args) > 1 {
		fmt.Fprintln(os.Stderr, "usage: sentinel verify-audit [file]")
		return 1
	}
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer f.Close()
		r = f
	}
	report, err := sentinel.VerifyChain(r)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit verification failed: %s\n", report.Failure)
		return 1
	}
	fmt.Printf("hash_valid=%t events=%d defects=%d retention=%s evidentiary=%t last_hash=%s\n",
		report.HashValid, report.Events, report.Defects, report.Retention, report.Evidentiary, report.LastHash)
	if report.CaseDefect {
		fmt.Fprintln(os.Stderr, "case defect: dropped or unwritten events make reconstruction incomplete")
		return 2
	}
	if report.Retention != "hash-chained" {
		fmt.Fprintln(os.Stderr, "local retention is not evidentiary until the hash-chained audit path is used")
	}
	return 0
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
