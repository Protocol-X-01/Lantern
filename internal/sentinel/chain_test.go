package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHashChainVerifiesIntactEvents(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	report, err := VerifyChain(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatalf("intact chain: %v (%s)", err, report.Failure)
	}
	if !report.HashValid || report.Events != 2 || report.CaseDefect {
		t.Fatalf("intact report = %+v", report)
	}
	if report.Retention != retentionLocal || report.Evidentiary {
		t.Fatalf("default local retention must stay non-evidentiary: %+v", report)
	}
}

func TestAlteredEventFailsVerification(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("got %d events, want 2: %s", len(lines), out.String())
	}

	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "score", mutate: func(e map[string]any) { e["score"] = 1 }},
		{name: "fingerprint", mutate: func(e map[string]any) { e["fingerprint"] = "ffffffffffffffffffffffffffffffff" }},
		{name: "request_id", mutate: func(e map[string]any) { e["request_id"] = "rewritten-id" }},
		{name: "decision", mutate: func(e map[string]any) { e["decision"] = "deny" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first map[string]any
			if err := json.Unmarshal(lines[0], &first); err != nil {
				t.Fatal(err)
			}
			tc.mutate(first)
			altered, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			copied := append([]byte{}, lines[1]...)
			payload := append(append(altered, '\n'), copied...)
			report, err := VerifyChain(bytes.NewReader(payload))
			if err == nil || report.HashValid {
				t.Fatalf("altered %s must fail verification: report=%+v err=%v", tc.name, report, err)
			}
		})
	}
}

func TestRemovedEventFailsVerification(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	emitChainRequest(s, "/admin", "browser")
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("got %d events, want 3", len(lines))
	}
	payload := append(append([]byte{}, lines[0]...), '\n')
	payload = append(payload, lines[2]...)
	report, err := VerifyChain(bytes.NewReader(payload))
	if err == nil || report.HashValid {
		t.Fatalf("removed middle event must fail verification: report=%+v err=%v", report, err)
	}
}

func TestReconstructionPreservesFingerprintAndRequestID(t *testing.T) {
	s, out := chainTestSentinel("")
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.77")
	r.Header.Set("X-Mirage-URI", "/.env")
	r.Header.Del("X-Mirage-UA")
	r.Header.Set("X-Mirage-Request-ID", "edge-reconstruct-1")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	fp := w.Header().Get("X-Mirage-Fingerprint")
	if fp == "" {
		t.Fatal("threshold crossing must emit a fingerprint")
	}
	var got event
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
		t.Fatal(err)
	}
	if got.RequestID != "edge-reconstruct-1" || got.Fingerprint != fp {
		t.Fatalf("reconstruction fields request_id=%q fingerprint=%q, want edge-reconstruct-1 and %q", got.RequestID, got.Fingerprint, fp)
	}
	if strings.Contains(out.String(), "192.0.2.77") {
		t.Fatalf("retained event leaked raw client address: %s", out.String())
	}
	report, err := VerifyChain(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !report.HashValid {
		t.Fatalf("preserved reconstruction fields must still verify: %+v", report)
	}
}

func TestHashChainedRetentionMarksPathUsed(t *testing.T) {
	s, out := chainTestSentinel("/var/tmp/mirage-audit.ndjson")
	emitChainRequest(s, "/", "browser")
	var got event
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
		t.Fatal(err)
	}
	if got.Retention != retentionHashChained {
		t.Fatalf("retention = %q, want %q", got.Retention, retentionHashChained)
	}
	report, err := VerifyChain(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !report.Evidentiary || report.Retention != retentionHashChained {
		t.Fatalf("hash-chained path report = %+v", report)
	}
}

func TestDropOnFullIsCaseDefect(t *testing.T) {
	sink := &gatedAuditWriter{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(sink.release) }) }
	defer unblock()
	cfg := testSentinel().cfg
	cfg.Threshold, cfg.RateScore = 25, 0
	s := New(cfg, sink)
	h := s.Handler()
	request := func() {
		r := authTestRequest()
		r.Header.Set("X-Mirage-URI", "/")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Errorf("policy status = %d, want 204", w.Code)
		}
	}
	done := make(chan struct{})
	go func() {
		request()
		close(done)
	}()
	select {
	case <-sink.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("audit worker did not begin its write")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("policy waited for the stalled audit write")
	}
	for range auditQueueCapacity + 2 {
		request()
	}
	if s.telemetryDropped.Load() == 0 || !s.caseDefective.Load() {
		t.Fatalf("full queue drops=%d defective=%t, want a case defect", s.telemetryDropped.Load(), s.caseDefective.Load())
	}
	unblock()
	ctxDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ctxDone <- s.ShutdownAudit(ctx)
	}()
	select {
	case err := <-ctxDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("audit drain timed out")
	}
	report, err := VerifyChain(bytes.NewReader(sink.Bytes()))
	if err != nil {
		t.Fatalf("retained copy after drops: %v (%s) log=%s", err, report.Failure, sink.String())
	}
	if !report.HashValid || !report.CaseDefect || report.Defects == 0 {
		t.Fatalf("drop-on-full must remain a case defect: %+v", report)
	}
	if !strings.Contains(sink.String(), `"kind":"case_defect"`) || !strings.Contains(sink.String(), reasonAuditQueueDrop) {
		t.Fatalf("missing case-defect event: %s", sink.String())
	}
}

type gatedAuditWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	entered chan struct{}
	release chan struct{}
	writes  int
}

func (w *gatedAuditWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	first := w.writes == 0
	w.writes++
	w.mu.Unlock()
	if first {
		close(w.entered)
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(data)
}

func (w *gatedAuditWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte{}, w.buf.Bytes()...)
}

func (w *gatedAuditWriter) String() string {
	return string(w.Bytes())
}

func chainTestSentinel(auditPath string) (*Sentinel, *bytes.Buffer) {
	var out bytes.Buffer
	cfg := testSentinel().cfg
	cfg.AuditPath = auditPath
	s := newSentinel(cfg, &out)
	return s, &out
}

func emitChainRequest(s *Sentinel, uri, ua string) {
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.88")
	r.Header.Set("X-Mirage-URI", uri)
	if ua == "" {
		r.Header.Del("X-Mirage-UA")
	} else {
		r.Header.Set("X-Mirage-UA", ua)
	}
	s.Handler().ServeHTTP(httptest.NewRecorder(), r)
}
