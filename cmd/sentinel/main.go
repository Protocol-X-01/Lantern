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
	"strconv"
	"strings"
	"syscall"
	"time"

	"mirage/internal/secret"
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
	addr := os.Getenv("LANTERN_LISTEN")
	if addr == "" {
		addr = os.Getenv("MIRAGE_LISTEN")
	}
	if addr == "" {
		addr = ":8080"
	}
	out, closer, seq, prev, err := auditSink(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if closer != nil {
		defer closer.Close()
	}
	policy := sentinel.New(cfg, out)
	if seq > 0 {
		policy.RestoreChain(seq, prev)
	}
	srv := &http.Server{Addr: addr, Handler: policy.Handler(), ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("lantern sentinel listening on %s mode=%s threshold=%d", addr, func() string {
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

func auditSink(cfg sentinel.Config) (io.Writer, io.Closer, uint64, string, error) {
	if cfg.AuditPath == "" {
		return os.Stdout, nil, 0, "", nil
	}
	f, err := os.OpenFile(cfg.AuditPath, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("LANTERN_AUDIT_PATH: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, nil, 0, "", fmt.Errorf("LANTERN_AUDIT_PATH: %w", err)
	}
	seq, prev, err := sentinel.LoadChainHead(f, cfg.Key)
	if err != nil {
		_ = f.Close()
		return nil, nil, 0, "", fmt.Errorf("LANTERN_AUDIT_PATH: retained copy failed verification: %w", err)
	}
	// The retained file is authoritative. Stdout remains an operational copy.
	return retainedAuditSink{file: sentinel.AppendOnlyFile{File: f}, stdout: os.Stdout}, f, seq, prev, nil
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
	opt := sentinel.VerifyOptions{}
	var path string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--expect-events":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "usage: sentinel verify-audit [--expect-events N] [--expect-last-hash HEX] [file]")
				return 1
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				fmt.Fprintln(os.Stderr, "expect-events must be a positive integer")
				return 1
			}
			opt.ExpectEvents = n
			i++
		case "--expect-last-hash":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "usage: sentinel verify-audit [--expect-events N] [--expect-last-hash HEX] [file]")
				return 1
			}
			opt.ExpectLastHash = strings.TrimSpace(args[i+1])
			i++
		case "-":
			path = "-"
		default:
			if strings.HasPrefix(args[i], "-") || path != "" {
				fmt.Fprintln(os.Stderr, "usage: sentinel verify-audit [--expect-events N] [--expect-last-hash HEX] [file]")
				return 1
			}
			path = args[i]
		}
	}
	key := os.Getenv("LANTERN_HMAC_KEY")
	if key == "" {
		key = os.Getenv("MIRAGE_HMAC_KEY")
	}
	if err := secret.Require("LANTERN_HMAC_KEY", key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	opt.Key = []byte(key)
	var r io.Reader = os.Stdin
	if path != "" && path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer f.Close()
		r = f
	}
	report, err := sentinel.VerifyChain(r, opt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit verification failed: %s\n", report.Failure)
		return 1
	}
	fmt.Printf("hash_valid=%t complete=%t events=%d defects=%d retention=%s evidentiary=%t last_hash=%s\n",
		report.HashValid, report.Complete, report.Events, report.Defects, report.Retention, report.Evidentiary, report.LastHash)
	if report.CaseDefect {
		fmt.Fprintln(os.Stderr, "case defect: dropped or unwritten events make reconstruction incomplete")
		return 2
	}
	if report.Retention != "hash-chained" {
		fmt.Fprintln(os.Stderr, "local retention is not evidentiary until the hash-chained audit path is used")
	}
	if !report.Complete {
		fmt.Fprintln(os.Stderr, "retain events and last_hash separately; a hash chain alone cannot prove trailing events were not deleted")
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
