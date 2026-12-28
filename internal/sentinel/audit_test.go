package sentinel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type stalledAuditWriter struct {
	entered chan struct{}
	release chan struct{}
	writes  int
}

func (w *stalledAuditWriter) Write(data []byte) (int, error) {
	if w.writes == 0 {
		close(w.entered)
	}
	<-w.release
	w.writes++
	return len(data), nil
}

func TestBlockedAuditSinkKeepsEnforcingAndBoundsQueue(t *testing.T) {
	sink := &stalledAuditWriter{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(sink.release) }) }
	defer unblock()
	cfg := testSentinel().cfg
	cfg.Threshold, cfg.RateScore = 25, 0
	cfg.Shadow, cfg.Enforce = false, true
	s := New(cfg, sink)
	h := s.Handler()
	request := func() bool {
		r := authTestRequest()
		r.Header.Set("X-Mirage-URI", "/api/requests")
		r.Header.Set("X-Mirage-Method", http.MethodPost)
		r.Header.Del("X-Mirage-UA")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code == http.StatusForbidden && w.Header().Get("X-Mirage-Decision") == "deny"
	}
	first := make(chan bool, 1)
	go func() { first <- request() }()
	select {
	case <-sink.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("audit worker did not begin its write")
	}
	select {
	case denied := <-first:
		if !denied {
			t.Fatal("starting the stalled audit write changed enforcement")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the policy response waited for the audit write")
	}
	filled := make(chan bool, 1)
	go func() {
		for range auditQueueCapacity + 2 {
			if !request() {
				filled <- false
				return
			}
		}
		filled <- true
	}()
	select {
	case allDenied := <-filled:
		if !allDenied {
			t.Fatal("full audit queue changed enforcement")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a full audit queue blocked policy evaluation")
	}
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "mirage_sentinel_telemetry_dropped_total 2\n") ||
		!strings.Contains(w.Body.String(), "mirage_sentinel_telemetry_write_failures_total 0\n") ||
		!strings.Contains(w.Body.String(), "mirage_sentinel_audit_case_defective 1\n") {
		t.Fatal("expected two dropped events, a case defect, and no failed writes")
	}

	// A shutdown deadline may expire while the sink remains stalled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.ShutdownAudit(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked audit shutdown = %v, want context cancellation", err)
	}
	unblock()
	drain, cancelDrain := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelDrain()
	if err := s.ShutdownAudit(drain); err != nil {
		t.Fatal(err)
	}
	if sink.writes != auditQueueCapacity+2 {
		t.Fatalf("drained %d events, want %d request events plus one case-defect record", sink.writes, auditQueueCapacity+2)
	}
	if !request() || s.telemetryDropped.Load() != 3 {
		t.Fatal("policy should continue enforcing and count drops after audit closure")
	}
}
