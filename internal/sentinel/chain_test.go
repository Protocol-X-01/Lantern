package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func chainKey() []byte {
	return testSentinel().cfg.Key
}

func verifyTestChain(data []byte, opt VerifyOptions) (ChainReport, error) {
	if len(opt.Key) == 0 {
		opt.Key = chainKey()
	}
	return VerifyChain(bytes.NewReader(data), opt)
}

func TestHashChainVerifiesIntactEvents(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	report, err := verifyTestChain(out.Bytes(), VerifyOptions{})
	if err != nil {
		t.Fatalf("intact chain: %v (%s)", err, report.Failure)
	}
	if !report.HashValid || report.Events != 2 || report.CaseDefect {
		t.Fatalf("intact report = %+v", report)
	}
	if report.Retention != retentionLocal || report.Evidentiary || report.Complete {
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
		mutate func(*event)
	}{
		{name: "score", mutate: func(e *event) { e.Score = 1 }},
		{name: "fingerprint", mutate: func(e *event) { e.Fingerprint = "ffffffffffffffffffffffffffffffff" }},
		{name: "request_id", mutate: func(e *event) { e.RequestID = "rewritten-id" }},
		{name: "decision", mutate: func(e *event) { e.Decision = "deny" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first event
			if err := json.Unmarshal(lines[0], &first); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&first)
			altered, err := json.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			copied := append([]byte{}, lines[1]...)
			payload := append(append(altered, '\n'), copied...)
			report, err := verifyTestChain(payload, VerifyOptions{})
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
	report, err := verifyTestChain(payload, VerifyOptions{})
	if err == nil || report.HashValid {
		t.Fatalf("removed middle event must fail verification: report=%+v err=%v", report, err)
	}
}

func TestTrailingDeletionFailsWithExpectedHead(t *testing.T) {
	s, out := chainTestSentinel("/var/tmp/mirage-audit.ndjson")
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	emitChainRequest(s, "/admin", "browser")
	intact, err := verifyTestChain(out.Bytes(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("got %d events, want 3", len(lines))
	}
	truncated := append(append([]byte{}, lines[0]...), '\n')
	truncated = append(truncated, lines[1]...)
	truncated = append(truncated, '\n')
	report, err := verifyTestChain(truncated, VerifyOptions{
		ExpectEvents:   intact.Events,
		ExpectLastHash: intact.LastHash,
	})
	if err == nil || report.HashValid {
		t.Fatalf("trailing deletion must fail when the retained head is checked: report=%+v err=%v", report, err)
	}
}

func TestNonCanonicalEventFailsVerification(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/", "browser")
	line := bytes.TrimSpace(out.Bytes())
	spaced := bytes.Replace(line, []byte(`"score":`), []byte(`"score": `), 1)
	if bytes.Equal(spaced, line) {
		t.Fatalf("could not insert non-canonical spacing: %s", line)
	}
	report, err := verifyTestChain(append(spaced, '\n'), VerifyOptions{})
	if err == nil || report.HashValid {
		t.Fatalf("non-canonical JSON must fail verification: report=%+v err=%v", report, err)
	}
	extra := append([]byte{}, line[:len(line)-1]...)
	extra = append(extra, []byte(`,"extra":true}`)...)
	report, err = verifyTestChain(append(extra, '\n'), VerifyOptions{})
	if err == nil || report.HashValid {
		t.Fatalf("unknown field must fail verification: report=%+v err=%v", report, err)
	}
	dup := bytes.Replace(line, []byte(`"score":`), []byte(`"score":1,"score":`), 1)
	report, err = verifyTestChain(append(dup, '\n'), VerifyOptions{})
	if err == nil || report.HashValid {
		t.Fatalf("duplicate score key must fail verification: report=%+v err=%v", report, err)
	}
	cased := bytes.Replace(line, []byte(`"score":`), []byte(`"Score":`), 1)
	report, err = verifyTestChain(append(cased, '\n'), VerifyOptions{})
	if err == nil || report.HashValid {
		t.Fatalf("case-variant score key must fail verification: report=%+v err=%v", report, err)
	}
}

func TestWrongKeyFailsVerification(t *testing.T) {
	s, out := chainTestSentinel("")
	emitChainRequest(s, "/", "browser")
	report, err := verifyTestChain(out.Bytes(), VerifyOptions{Key: []byte("different-hmac-key-0123456789abcdef012345")})
	if err == nil || report.HashValid {
		t.Fatalf("wrong key must fail verification: report=%+v err=%v", report, err)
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
	report, err := verifyTestChain(out.Bytes(), VerifyOptions{})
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
	report, err := verifyTestChain(out.Bytes(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Retention != retentionHashChained || report.Evidentiary || report.Complete {
		t.Fatalf("hash-chained path without a separately retained head must stay incomplete: %+v", report)
	}
	report, err = verifyTestChain(out.Bytes(), VerifyOptions{ExpectEvents: report.Events, ExpectLastHash: report.LastHash})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Evidentiary || !report.Complete {
		t.Fatalf("hash-chained path with retained head report = %+v", report)
	}
}

func TestRestartResumesHashChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.ndjson")
	cfg := testSentinel().cfg
	cfg.AuditPath = path
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	s := newSentinel(cfg, AppendOnlyFile{File: f})
	emitChainRequest(s, "/.env", "")
	emitChainRequest(s, "/", "browser")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	seq, prev, err := LoadChainHead(f, cfg.Key)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 2 {
		t.Fatalf("resume seq = %d, want 2", seq)
	}
	s = newSentinel(cfg, AppendOnlyFile{File: f})
	s.RestoreChain(seq, prev)
	emitChainRequest(s, "/admin", "browser")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	report, err := verifyTestChain(data, VerifyOptions{})
	if err != nil {
		t.Fatalf("restarted chain: %v (%s) log=%s", err, report.Failure, data)
	}
	if report.Events != 3 {
		t.Fatalf("restarted events = %d, want 3", report.Events)
	}
}

func TestAppendOnlyFileRollsBackFailedWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.ndjson")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sink := AppendOnlyFile{File: f}
	if _, err := sink.Write([]byte("intact\n")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := (AppendOnlyFile{File: ro}).Write([]byte("fragment")); err == nil {
		t.Fatal("read-only append must fail")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "intact\n" {
		t.Fatalf("failed append left a fragment: %q", data)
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
		if w.Code != 204 {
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
	report, err := verifyTestChain(sink.Bytes(), VerifyOptions{})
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

func TestPostCloseDropDoesNotFlushOnRequestPath(t *testing.T) {
	sink := &gatedAuditWriter{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(sink.release) }) }
	defer unblock()
	cfg := testSentinel().cfg
	cfg.Threshold, cfg.RateScore = 25, 0
	s := New(cfg, sink)
	h := s.Handler()
	request := func() int {
		r := authTestRequest()
		r.Header.Set("X-Mirage-URI", "/")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	done := make(chan struct{})
	go func() {
		if code := request(); code != 204 {
			t.Errorf("policy status = %d, want 204", code)
		}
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
	closed := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_ = s.ShutdownAudit(ctx)
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown wait did not return while the writer was stalled")
	}
	post := make(chan int, 1)
	go func() { post <- request() }()
	select {
	case code := <-post:
		if code != 204 {
			t.Fatalf("post-close policy status = %d, want 204", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request after audit close waited for the stalled writer")
	}
	if s.telemetryDropped.Load() == 0 || !s.caseDefective.Load() {
		t.Fatalf("post-close drop=%d defective=%t, want a case defect", s.telemetryDropped.Load(), s.caseDefective.Load())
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
