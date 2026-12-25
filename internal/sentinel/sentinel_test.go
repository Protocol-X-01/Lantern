package sentinel

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"mirage/internal/secret"
)

const testGatewayToken = "gateway-test-token-012345678901234567890"

func testSentinel() *Sentinel {
	return newSentinel(Config{Threshold: 60, Shadow: true, Enforce: false, Key: []byte("secure-hmac-key-0123456789abcdef0123456789"), GatewayToken: testGatewayToken, Limit: 2, RateScore: 25, Window: time.Minute}, os.Stdout)
}

func authTestRequest() *http.Request {
	r := httptest.NewRequest("GET", "/auth", nil)
	r.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
	r.Header.Set("X-Mirage-Method", http.MethodGet)
	r.Header.Set("X-Mirage-Request-ID", "edge-test-1.0")
	r.Header.Set("X-Mirage-UA", "browser")
	return r
}
func TestNormalRequestAllowsWithoutFingerprint(t *testing.T) {
	s := testSentinel()
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.1")
	r.Header.Set("X-Mirage-URI", "/")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("X-Mirage-Fingerprint") != "" || w.Header().Get("X-Mirage-Score") != "0" {
		t.Fatalf("unexpected result: %d %v", w.Code, w.Header())
	}
	if !strings.Contains(out.String(), `"score":0,"reasons":[]`) {
		t.Fatalf("benign request must emit a zero score without reasons: %s", out.String())
	}
}

func TestMissingTrustedUserAgentIsScored(t *testing.T) {
	s := testSentinel()
	r := authTestRequest()
	r.Header.Del("X-Mirage-UA")
	r.Header.Set("X-Mirage-Client", "192.0.2.3")
	r.Header.Set("X-Mirage-URI", "/")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "25" {
		t.Fatalf("missing trusted User-Agent score = %s, want 25", got)
	}
}

func TestAuthRejectsUntrustedCallers(t *testing.T) {
	s := testSentinel()
	for _, token := range []string{"", "attacker-controlled"} {
		r := httptest.NewRequest("GET", "/auth", nil)
		r.Header.Set("X-Mirage-Gateway-Key", token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("untrusted auth caller status = %d, want 403", w.Code)
		}
	}
}

func TestAuthRejectsIngressCredentialLeak(t *testing.T) {
	s := testSentinel()
	r := authTestRequest()
	r.Header.Set("X-Mirage-Ingress-Key", "must-not-reach-sentinel")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("auth request carrying ingress credential status = %d, want 403", w.Code)
	}
}
func TestThresholdFingerprintAndShadowDecision(t *testing.T) {
	s := testSentinel()
	r := authTestRequest()
	r.Header.Del("X-Mirage-UA")
	r.Header.Set("X-Mirage-Client", "192.0.2.2")
	r.Header.Set("X-Mirage-URI", "/.env")
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Header().Get("X-Mirage-Fingerprint") == "" || w.Header().Get("X-Mirage-Decision") != "allow" {
		t.Fatalf("shadow mode must observe without diverting: %v", w.Header())
	}
	if !strings.Contains(out.String(), `"decision":"allow"`) || !strings.Contains(out.String(), `"would_decide":"deceive"`) {
		t.Fatalf("shadow telemetry must preserve effective and would-enforce decisions: %s", out.String())
	}
}
func TestEnforcementRequiresBothFlags(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	r := authTestRequest()
	r.Header.Del("X-Mirage-UA")
	r.Header.Set("X-Mirage-Client", "x")
	r.Header.Set("X-Mirage-URI", "/.env")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Header().Get("X-Mirage-Decision") != "deceive" {
		t.Fatal("expected verified threshold to divert")
	}
	s.cfg.Shadow = true
	s.cfg.Enforce = false
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Header().Get("X-Mirage-Decision") != "allow" {
		t.Fatal("canonical shadow mode must observe without diverting")
	}
}

func TestUnsafeOrBodyBearingThresholdRequestDoesNotReachDeception(t *testing.T) {
	for _, tc := range []struct {
		name             string
		method           string
		contentLength    string
		transferEncoding string
	}{
		{name: "unsafe_method", method: http.MethodPost},
		{name: "get_with_body", method: http.MethodGet, contentLength: "12"},
		{name: "chunked_read_method", method: http.MethodGet, transferEncoding: "chunked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSentinel()
			s.cfg.Shadow = false
			s.cfg.Enforce = true
			var out bytes.Buffer
			s.logger = log.New(&out, "", 0)
			r := authTestRequest()
			r.Header.Set("X-Mirage-Method", tc.method)
			r.Header.Set("X-Mirage-Content-Length", tc.contentLength)
			r.Header.Set("X-Mirage-Transfer-Encoding", tc.transferEncoding)
			r.Header.Set("X-Mirage-Client", "192.0.2.31")
			r.Header.Set("X-Mirage-URI", "/%252e%252e")
			r.Header.Set("X-Mirage-UA", "browser")
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || w.Header().Get("X-Mirage-Decision") != "deny" {
				t.Fatalf("unsafe threshold request result = %d decision=%q, want 403/deny", w.Code, w.Header().Get("X-Mirage-Decision"))
			}
			if !strings.Contains(out.String(), `"unsafe_method_or_body_no_deception"`) || !strings.Contains(out.String(), `"would_decide":"deny"`) {
				t.Fatalf("missing safety telemetry: %s", out.String())
			}
		})
	}
}

func TestFramingScoreSignals(t *testing.T) {
	for _, tc := range []struct {
		name, cl, te string
		want         int
		reason       string
	}{
		{name: "plain", cl: "12", te: "", want: 0},
		{name: "chunked", cl: "", te: "chunked", want: 10, reason: "chunked_upload"},
		{name: "chunked_case", cl: "", te: "Chunked", want: 10, reason: "chunked_upload"},
		{name: "ambiguous", cl: "4", te: "chunked", want: 60, reason: "ambiguous_framing_headers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, reasons := framingScore(tc.cl, tc.te)
			if n != tc.want {
				t.Fatalf("framingScore(%q,%q) = %d, want %d", tc.cl, tc.te, n, tc.want)
			}
			if tc.want > 0 && (len(reasons) != 1 || reasons[0] != tc.reason) {
				t.Fatalf("framingScore reasons = %v, want [%s]", reasons, tc.reason)
			}
		})
	}
}

func TestChunkedUploadIsScoredWithoutContentLength(t *testing.T) {
	s := testSentinel()
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.41")
	r.Header.Set("X-Mirage-URI", "/")
	r.Header.Set("X-Mirage-Transfer-Encoding", "chunked")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "10" {
		t.Fatalf("chunked upload score = %s, want 10", got)
	}
	if !strings.Contains(out.String(), `"chunked_upload"`) {
		t.Fatalf("missing chunked_upload telemetry: %s", out.String())
	}
}

func TestAmbiguousFramingEscalatesAndDeniesUnsafeBody(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Method", http.MethodPost)
	r.Header.Set("X-Mirage-Client", "192.0.2.42")
	r.Header.Set("X-Mirage-URI", "/.env")
	r.Header.Set("X-Mirage-Client-Content-Length", "4")
	r.Header.Set("X-Mirage-Transfer-Encoding", "chunked")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "95" {
		t.Fatalf("ambiguous framing + sensitive path score = %s, want 95", got)
	}
	if w.Code != http.StatusForbidden || w.Header().Get("X-Mirage-Decision") != "deny" {
		t.Fatalf("ambiguous threshold request result = %d decision=%q, want 403/deny", w.Code, w.Header().Get("X-Mirage-Decision"))
	}
	if !strings.Contains(out.String(), `"ambiguous_framing_headers"`) {
		t.Fatalf("missing ambiguous framing telemetry: %s", out.String())
	}
}

func TestUnsafeThresholdRequestRemainsObservableInShadowMode(t *testing.T) {
	s := testSentinel()
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Method", http.MethodPost)
	r.Header.Set("X-Mirage-Client", "192.0.2.32")
	r.Header.Set("X-Mirage-URI", "/%252e%252e")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Header().Get("X-Mirage-Decision") != "allow" {
		t.Fatalf("shadow request result = %d decision=%q, want 204/allow", w.Code, w.Header().Get("X-Mirage-Decision"))
	}
	if !strings.Contains(out.String(), `"decision":"allow"`) || !strings.Contains(out.String(), `"would_decide":"deny"`) {
		t.Fatalf("shadow telemetry should record would-deny: %s", out.String())
	}
}
func TestFingerprintIsPseudonymousAndStable(t *testing.T) {
	s := testSentinel()
	a := s.fingerprint("192.0.2.3", "ua")
	if len(a) != 32 || a == "192.0.2.3" || a != s.fingerprint("192.0.2.3", "ua") {
		t.Fatal("fingerprint invariant failed")
	}
	if a == s.fingerprint("192.0.2.4", "ua") || a == s.fingerprint("192.0.2.3", "different-ua") {
		t.Fatal("fingerprint should be bound to peer IP and User-Agent")
	}
	rotated := newSentinel(s.cfg, os.Stdout)
	rotated.cfg.Key = []byte(strings.Repeat("r", 32))
	if a == rotated.fingerprint("192.0.2.3", "ua") {
		t.Fatal("key rotation should change the pseudonym")
	}
}

func TestLiteralTraversalCrossesThreshold(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.12")
	r.Header.Set("X-Mirage-URI", "/../../etc/passwd")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "95" {
		t.Fatalf("literal traversal score = %s, want 95", got)
	}
	if got := w.Header().Get("X-Mirage-Decision"); got != "deceive" {
		t.Fatalf("literal traversal decision = %s, want deceive", got)
	}
}

func TestAmbiguousFramingAloneDeniesInEnforceMode(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	r := authTestRequest()
	r.Header.Set("X-Mirage-Method", http.MethodPost)
	r.Header.Set("X-Mirage-Client", "192.0.2.13")
	r.Header.Set("X-Mirage-URI", "/")
	r.Header.Set("X-Mirage-UA", "browser")
	r.Header.Set("X-Mirage-Client-Content-Length", "4")
	r.Header.Set("X-Mirage-Transfer-Encoding", "chunked")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || w.Header().Get("X-Mirage-Decision") != "deny" || w.Header().Get("X-Mirage-Score") != "60" {
		t.Fatalf("ambiguous framing result = %d score=%s decision=%s", w.Code, w.Header().Get("X-Mirage-Score"), w.Header().Get("X-Mirage-Decision"))
	}
}

func TestEncodedTraversalScoringUsesRawPath(t *testing.T) {
	s := testSentinel()
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.8")
	r.Header.Set("X-Mirage-URI", "/%2e%2e")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "95" {
		t.Fatalf("encoded traversal score = %s, want 95", got)
	}
}

func TestDoubleEncodedTraversalCrossesThreshold(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.10")
	r.Header.Set("X-Mirage-URI", "/%252e%252e")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "95" {
		t.Fatalf("double-encoded traversal score = %s, want 95", got)
	}
	if got := w.Header().Get("X-Mirage-Decision"); got != "deceive" {
		t.Fatalf("verified encoded traversal should cross the configured threshold, got %s", got)
	}
}

func TestDeepEncodedTraversalCrossesThreshold(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.11")
	r.Header.Set("X-Mirage-URI", "/%2525252e%2525252e")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Header().Get("X-Mirage-Score") != "95" || w.Header().Get("X-Mirage-Decision") != "deceive" {
		t.Fatalf("four-layer encoded traversal should be detected and diverted: score=%s decision=%s", w.Header().Get("X-Mirage-Score"), w.Header().Get("X-Mirage-Decision"))
	}
}

func TestEncodedTraversalInspectionLimitDoesNotBecomeAnEvasion(t *testing.T) {
	for _, layers := range []int{16, 64, 65, 128} {
		t.Run(fmt.Sprintf("layers_%d", layers), func(t *testing.T) {
			candidate := "%2e%2e"
			for i := 1; i < layers; i++ {
				candidate = strings.ReplaceAll(candidate, "%", "%25")
			}
			if !hasEncodedTraversal("/" + candidate) {
				t.Fatalf("%d-layer traversal was not detected", layers)
			}
		})
	}
	if hasEncodedTraversal("/ordinary%20path") {
		t.Fatal("ordinary encoded space was incorrectly flagged as traversal")
	}
}

func TestDeeplyEncodedSensitivePathsAndQueriesAreObserved(t *testing.T) {
	nested := func(value string, layers int) string {
		for i := 0; i < layers; i++ {
			value = strings.ReplaceAll(value, "%", "%25")
		}
		return value
	}
	for _, layers := range []int{4, 64, 65} {
		t.Run(fmt.Sprintf("path_%d_layers", layers), func(t *testing.T) {
			if !hasSensitivePath("/", "/"+nested("%2Fwp-admin", layers)) {
				t.Fatalf("%d-layer sensitive path was not observed", layers)
			}
		})
		t.Run(fmt.Sprintf("query_%d_layers", layers), func(t *testing.T) {
			if !hasSensitiveQuery("next=" + nested("%2F.env", layers)) {
				t.Fatalf("%d-layer sensitive query was not observed", layers)
			}
		})
	}
	if hasSensitivePath("/journey", "/journey") || hasSensitiveQuery("status=ready") {
		t.Fatal("benign path/query was incorrectly classified as sensitive")
	}
}

func TestSensitivePathInQueryIsObservedBelowThreshold(t *testing.T) {
	s := testSentinel()
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.12")
	r.Header.Set("X-Mirage-URI", "/?next=/.env")
	r.Header.Set("X-Mirage-UA", "browser")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Header().Get("X-Mirage-Score") != "35" || w.Header().Get("X-Mirage-Decision") != "allow" {
		t.Fatalf("query probe should be recorded below threshold: score=%s decision=%s", w.Header().Get("X-Mirage-Score"), w.Header().Get("X-Mirage-Decision"))
	}
}

func TestRateStateIsBoundedAndFailsOpenWhenSaturated(t *testing.T) {
	s := testSentinel()
	fillRateTable(s, s.now())
	score, reasons := s.score("198.51.100.1", "/", "", "", "browser", 0)
	if score != 0 || len(s.rates.clients) != maxRateClients {
		t.Fatalf("saturated rate state should remain bounded and add no risk points: score=%d size=%d", score, len(s.rates.clients))
	}
	for _, r := range reasons {
		if r == "rate_state_capacity_open" {
			t.Fatalf("should not emit capacity-open reason with eviction, got %v", reasons)
		}
	}
	// The new client replaced the oldest entry; the table is still full.
	if _, exists := s.rates.clients["198.51.100.1"]; !exists {
		t.Fatalf("new client should be admitted via eviction, not rejected")
	}
}

func TestRateStateSaturationPreservesOtherSignals(t *testing.T) {
	s := testSentinel()
	fillRateTable(s, s.now())
	score, reasons := s.score("198.51.100.9", "/.env", "/.env", "", "sqlmap", 0)
	if score != 60 || len(s.rates.clients) != maxRateClients {
		t.Fatalf("saturated table should skip only new-client rate points, preserving other signals: score=%d size=%d", score, len(s.rates.clients))
	}
	joined := strings.Join(reasons, ",")
	for _, reason := range []string{"sensitive_path_probe", "automation_or_missing_user_agent"} {
		if !strings.Contains(joined, reason) {
			t.Errorf("missing reason %q from %v", reason, reasons)
		}
	}
	// New client admitted via eviction; no capacity-open reason.
	for _, r := range reasons {
		if r == "rate_state_capacity_open" {
			t.Fatalf("should not emit capacity-open reason with eviction, got %v", reasons)
		}
	}
}

func TestOneRequestPerIdentityAvoidsPerClientRateSignal(t *testing.T) {
	s := testSentinel()
	const identities = 100_000
	for i := 0; i < identities; i++ {
		client := fmt.Sprintf("2001:db8::%x", i)
		score, reasons := s.score(client, "/", "", "", "browser", 0)
		if score != 0 || strings.Contains(strings.Join(reasons, ","), "request_rate_threshold") {
			t.Fatalf("one request from identity %s unexpectedly triggered per-client rate scoring: score=%d reasons=%v", client, score, reasons)
		}
	}
	if len(s.rates.clients) != maxRateClients || s.rates.expiry.Len() != maxRateClients {
		t.Fatalf("rotating source identities must not exceed bounded state: got %d entries, %d queued",
			len(s.rates.clients), s.rates.expiry.Len())
	}
	// With eviction, no identity is admitted without tracking: capacity-open stays at zero.
	if got, want := s.rateMetrics().CapacityOpenTotal, uint64(0); got != want {
		t.Fatalf("capacity-open telemetry = %d, want %d with eviction", got, want)
	}
}

func TestRepeatedIdentityCrossesConfiguredRateLimitAndWindowResets(t *testing.T) {
	s := testSentinel()
	now := time.Now()
	s.now = func() time.Time { return now }
	client := "192.0.2.55"
	for request := 1; request <= s.cfg.Limit+1; request++ {
		score, reasons := s.score(client, "/", "", "", "browser", 0)
		if request <= s.cfg.Limit && score != 0 {
			t.Fatalf("request %d unexpectedly scored %d before rate limit", request, score)
		}
		if request == s.cfg.Limit+1 && (score != 25 || !strings.Contains(strings.Join(reasons, ","), "request_rate_threshold")) {
			t.Fatalf("request over configured limit should score 25: score=%d reasons=%v", score, reasons)
		}
	}
	now = now.Add(s.cfg.Window)
	if score, reasons := s.score(client, "/", "", "", "browser", 0); score != 0 || strings.Contains(strings.Join(reasons, ","), "request_rate_threshold") {
		t.Fatalf("expired bucket did not reset: score=%d reasons=%v", score, reasons)
	}
}

func TestRateWindowResetsAtExactBoundary(t *testing.T) {
	s := testSentinel()
	s.cfg.Limit = 1
	base := time.Date(2026, time.December, 14, 21, 0, 0, 0, time.UTC)
	now := base
	s.now = func() time.Time { return now }

	if score, _ := s.score("192.0.2.77", "/", "", "", "browser", 0); score != 0 {
		t.Fatalf("first request score = %d, want 0", score)
	}
	now = base.Add(s.cfg.Window - time.Nanosecond)
	if score, _ := s.score("192.0.2.77", "/", "", "", "browser", 0); score != 25 {
		t.Fatalf("request inside window score = %d, want 25", score)
	}
	now = base.Add(s.cfg.Window)
	if score, _ := s.score("192.0.2.77", "/", "", "", "browser", 0); score != 0 {
		t.Fatalf("request at exact window boundary score = %d, want reset", score)
	}

}

func fillRateTable(s *Sentinel, start time.Time) {
	for i := 0; i < maxRateClients; i++ {
		s.rates.observe(fmt.Sprintf("198.18.%d.%d", i/256, i%256), start, s.cfg.Window, s.cfg.Limit)
	}
}

func TestRatePressureDoesNotDivertMissingUserAgentForSharedPeer(t *testing.T) {
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	peer := "192.0.2.88"
	for request := 0; request < s.cfg.Limit; request++ {
		s.score(peer, "/", "", "", "browser", 0)
	}
	r := authTestRequest()
	r.Header.Del("X-Mirage-UA")
	r.Header.Set("X-Mirage-Client", peer)
	r.Header.Set("X-Mirage-URI", "/")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Mirage-Score"); got != "50" {
		t.Fatalf("shared-peer request score = %s, want 50", got)
	}
	if got := w.Header().Get("X-Mirage-Decision"); got != "allow" {
		t.Fatalf("shared-peer request decision = %s, want allow", got)
	}
}

func TestRatePressureEscalatesSensitivePath(t *testing.T) {
	s := testSentinel()
	peer := "192.0.2.89"
	for request := 0; request < s.cfg.Limit; request++ {
		s.score(peer, "/", "", "", "browser", 0)
	}
	if score, reasons := s.score(peer, "/.env", "/.env", "", "browser", 0); score != 60 || !strings.Contains(strings.Join(reasons, ","), "request_rate_threshold") {
		t.Fatalf("rate pressure should escalate a sensitive path to threshold: score=%d reasons=%v", score, reasons)
	}
}

func TestFullRateTableAdmitsNewPeerAtFirstExpiry(t *testing.T) {
	s := testSentinel()
	now := time.Now()
	fillRateTable(s, now)
	now = now.Add(s.cfg.Window - time.Nanosecond)
	s.now = func() time.Time { return now }
	score, reasons := s.score("198.51.100.10", "/", "", "", "browser", 0)
	if score != 0 || len(reasons) != 0 {
		t.Fatalf("before expiry: new peer should be admitted via eviction: score=%d reasons=%v", score, reasons)
	}
	if s.rates.clients["198.51.100.10"] == nil {
		t.Fatalf("new peer should be admitted to a full table via eviction")
	}
	now = now.Add(time.Nanosecond)
	// Renew the oldest identity before admitting another new one.
	s.score("198.18.0.0", "/", "", "", "browser", 0)
	score, reasons = s.score("198.51.100.11", "/", "", "", "browser", 0)
	if score != 0 || len(reasons) != 0 || s.rates.clients["198.51.100.11"] == nil {
		t.Fatalf("at expiry: second new peer was not admitted: score=%d reasons=%v", score, reasons)
	}
	snapshot := s.rateMetrics()
	if s.rates.clients["198.18.0.0"] == nil || snapshot.Entries > maxRateClients {
		t.Fatalf("table should stay bounded with eviction: %+v", snapshot)
	}
	if snapshot.CapacityOpenTotal != 0 {
		t.Fatalf("capacity-open telemetry should be zero with eviction: %+v", snapshot)
	}
}

func TestRateMetricsAreAuthorizedAndExcludeRawAddresses(t *testing.T) {
	s := testSentinel()
	for request := 0; request <= s.cfg.Limit; request++ {
		s.score("192.0.2.123", "/", "", "", "browser", 0)
	}

	for _, token := range []string{"", "attacker-controlled"} {
		r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		r.Header.Set("X-Mirage-Gateway-Key", token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("metrics status with untrusted token = %d, want 403", w.Code)
		}
	}

	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, expected := range []string{
		"mirage_sentinel_rate_entries 1",
		"mirage_sentinel_rate_threshold_total 1",
		"mirage_sentinel_telemetry_write_failures_total 0",
		"mirage_sentinel_policy_info{build_id=\"local-unversioned\",policy_id=\"sha256-",
		"policy_schema_version=\"mirage-policy-schema-v4\"",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "192.0.2.123") {
		t.Fatalf("metrics leaked raw client address: %s", body)
	}
}

func TestPolicyDecisionMetrics(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		cfg := testSentinel().cfg
		cfg.Shadow, cfg.Enforce = !enforce, enforce
		cfg.Threshold, cfg.RateScore, cfg.Limit = 25, 0, 100
		t.Run(mode(cfg), func(t *testing.T) {
			s := newSentinel(cfg, os.Stdout)
			// Count outcomes even when individual audit writes fail.
			s.logger = log.New(failingAuditWriter{}, "", 0)
			handler := s.Handler()
			metrics := func() string {
				r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
				r.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("metrics status = %d", w.Code)
				}
				return w.Body.String()
			}
			check := func(body string, initial bool) {
				t.Helper()
				var series int
				for _, line := range strings.Split(body, "\n") {
					if strings.HasPrefix(line, "mirage_sentinel_policy_decisions_total{") {
						series++
					}
				}
				if series != 3 {
					t.Fatalf("policy counter series = %d, want 3", series)
				}
				for _, want := range []struct {
					action string
					count  int
				}{{"allow", 2}, {"deceive", 1}, {"deny", 1}} {
					effective := "allow"
					if enforce {
						effective = want.action
					}
					if initial {
						want.count = 0
					}
					line := fmt.Sprintf("mirage_sentinel_policy_decisions_total{mode=%q,decision=%q,would_decide=%q} %d\n",
						mode(cfg), effective, want.action, want.count)
					if !strings.Contains(body, line) {
						t.Errorf("metrics missing %q", line)
					}
				}
			}
			check(metrics(), true)
			for _, req := range []struct {
				method, ua, would string
				trusted           bool
			}{
				{http.MethodGet, "browser", "allow", true},
				{http.MethodGet, "browser", "allow", true},
				{http.MethodGet, "", "deceive", true},
				{http.MethodPost, "", "deny", true},
				{http.MethodGet, "browser", "", false},
			} {
				r := authTestRequest()
				r.Header.Set("X-Mirage-URI", "/journey")
				r.Header.Set("X-Mirage-Method", req.method)
				r.Header.Set("X-Mirage-UA", req.ua)
				if !req.trusted {
					r.Header.Del("X-Mirage-Gateway-Key")
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if !req.trusted {
					if w.Code != http.StatusForbidden {
						t.Fatalf("unauthenticated status = %d", w.Code)
					}
					continue
				}
				effective := "allow"
				if enforce {
					effective = req.would
				}
				if got := w.Header().Get("X-Mirage-Decision"); got != effective {
					t.Errorf("effective decision = %q, want %q", got, effective)
				}
			}
			body := metrics()
			check(body, false)
			if !strings.Contains(body, "mirage_sentinel_telemetry_write_failures_total 4\n") {
				t.Fatal("expected one failed audit write per evaluated decision")
			}
		})
	}
}

func TestRateCounterSaturatesWithoutIntegerGrowth(t *testing.T) {
	s := testSentinel()
	s.rates.observe("192.0.2.9", s.now(), s.cfg.Window, s.cfg.Limit)
	b := s.rates.clients["192.0.2.9"].Value.(*bucket)
	b.count = int(^uint(0) >> 1)
	_, _ = s.score("192.0.2.9", "/", "", "", "browser", 0)
	if got := b.count; got != int(^uint(0)>>1) {
		t.Fatalf("counter unexpectedly changed: %d", got)
	}
}

func TestConfigValidatesEncryptedGatewayToken(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", "")
	fixture := sha256.Sum256([]byte("Sentinel encrypted gateway configuration test"))
	key := fmt.Sprintf("%x", fixture[:16])
	t.Setenv("MIRAGE_TOKEN_KEY", key)
	t.Setenv("MIRAGE_ENCRYPTED_GATEWAY_TOKEN", testGatewayToken)
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected plaintext to be rejected in the ciphertext setting")
	}

	for _, token := range []string{testGatewayToken, ""} {
		ciphertext, err := secret.Encrypt([]byte(key), token)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("MIRAGE_ENCRYPTED_GATEWAY_TOKEN", ciphertext)
		config, err := ConfigFromEnv()
		if token == "" {
			if err == nil {
				t.Fatal("expected encrypted empty credential to be rejected")
			}
		} else if err != nil || config.GatewayToken != testGatewayToken {
			t.Fatalf("expected valid encrypted gateway credential to load: %v", err)
		}
	}
}

func TestConfigRejectsMalformedBooleanAndOutOfRangeWindow(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", testGatewayToken)
	t.Setenv("MIRAGE_THRESHOLD", "60")
	t.Setenv("MIRAGE_RATE_LIMIT", "30")
	t.Setenv("MIRAGE_RATE_SCORE", "25")
	t.Setenv("MIRAGE_RATE_WINDOW_SECONDS", "10")
	t.Setenv("MIRAGE_SHADOW", "tru")
	t.Setenv("MIRAGE_ENFORCE", "false")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected malformed shadow boolean to be rejected")
	}
	t.Setenv("MIRAGE_SHADOW", "true")
	t.Setenv("MIRAGE_ENFORCE", "false")
	t.Setenv("MIRAGE_RATE_SCORE", "101")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected excessive rate score to be rejected")
	}
	t.Setenv("MIRAGE_RATE_SCORE", "60")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected a rate score that reaches the threshold on its own to be rejected")
	}
	t.Setenv("MIRAGE_RATE_SCORE", "59")
	if _, err := ConfigFromEnv(); err != nil {
		t.Fatalf("expected rate score below threshold to be accepted: %v", err)
	}
	t.Setenv("MIRAGE_RATE_SCORE", "25")
	t.Setenv("MIRAGE_BUILD_ID", "invalid build id")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected unsafe build identifier to be rejected")
	}
	t.Setenv("MIRAGE_BUILD_ID", "review-candidate-2026.12")
	if _, err := ConfigFromEnv(); err != nil {
		t.Fatalf("expected safe build identifier to be accepted: %v", err)
	}
	t.Setenv("MIRAGE_BUILD_ID", "")
	t.Setenv("MIRAGE_RATE_WINDOW_SECONDS", "3601")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected excessive rate window to be rejected")
	}
	t.Setenv("MIRAGE_RATE_WINDOW_SECONDS", "10")
	t.Setenv("MIRAGE_THRESHOLD", "sixty")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected malformed threshold integer to be rejected")
	}
}

func TestConfigRejectsAmbiguousPolicyModes(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", testGatewayToken)
	for _, tc := range []struct {
		shadow  string
		enforce string
		valid   bool
	}{
		{shadow: "true", enforce: "false", valid: true},
		{shadow: "false", enforce: "true", valid: true},
		{shadow: "true", enforce: "true", valid: false},
		{shadow: "false", enforce: "false", valid: false},
	} {
		t.Run(tc.shadow+"_"+tc.enforce, func(t *testing.T) {
			t.Setenv("MIRAGE_SHADOW", tc.shadow)
			t.Setenv("MIRAGE_ENFORCE", tc.enforce)
			_, err := ConfigFromEnv()
			if (err == nil) != tc.valid {
				t.Fatalf("ConfigFromEnv() error = %v, valid=%t", err, tc.valid)
			}
		})
	}
}

func TestConfigUsesConservativeDefaultRateScore(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", testGatewayToken)
	t.Setenv("MIRAGE_RATE_SCORE", "")
	config, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv() error = %v", err)
	}
	if config.RateScore != 25 {
		t.Fatalf("default rate score = %d, want 25", config.RateScore)
	}
}

func TestConfigRejectsExampleSecretPlaceholders(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "replace-with-at-least-32-random-characters")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", testGatewayToken)
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected HMAC example placeholder to be rejected")
	}
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", "replace-with-a-separate-random-gateway-credential-of-at-least-32-characters")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("expected gateway-token example placeholder to be rejected")
	}
}

func TestTelemetryExcludesRawClientAddress(t *testing.T) {
	var out bytes.Buffer
	s := newSentinel(Config{Threshold: 60, Shadow: true, Key: []byte(strings.Repeat("k", 32)), GatewayToken: testGatewayToken, Limit: 2, Window: time.Minute}, os.Stdout)
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.44")
	r.Header.Set("X-Mirage-URI", "/.env")
	r.Header.Set("X-Mirage-UA", "sqlmap")
	s.Handler().ServeHTTP(httptest.NewRecorder(), r)
	if strings.Contains(out.String(), "192.0.2.44") {
		t.Fatalf("telemetry leaked raw client address: %s", out.String())
	}
}

func TestTelemetryCarriesTrustedAuditIdentifiers(t *testing.T) {
	var out bytes.Buffer
	s := newSentinel(Config{Threshold: 60, Shadow: true, Key: []byte(strings.Repeat("k", 32)), GatewayToken: testGatewayToken, BuildID: "review-candidate-2026.12", Limit: 2, RateScore: 25, Window: time.Minute}, os.Stdout)
	s.logger = log.New(&out, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.46")
	r.Header.Set("X-Mirage-URI", "/.env")
	r.Header.Set("X-Mirage-UA", "sqlmap")
	r.Header.Set("X-Mirage-Request-ID", "17-2-1773533800.125")
	s.Handler().ServeHTTP(httptest.NewRecorder(), r)
	event := out.String()
	for _, expected := range []string{
		`"request_id":"17-2-1773533800.125"`,
		`"policy_id":"sha256-`,
		`"policy_schema_version":"` + policySchemaVersion + `"`,
		`"build_id":"review-candidate-2026.12"`,
	} {
		if !strings.Contains(event, expected) {
			t.Fatalf("telemetry missing %q: %s", expected, event)
		}
	}
	if strings.Contains(event, "192.0.2.46") {
		t.Fatalf("telemetry leaked raw client address: %s", event)
	}
}

func BenchmarkSaturatedRateLookup(b *testing.B) {
	s := testSentinel()
	now := time.Now()
	s.now = func() time.Time { return now }
	fillRateTable(s, now)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			s.score("2001:db8::1", "/", "", "", "browser", 0)
		}
	})
}

type failingAuditWriter struct{}

func (failingAuditWriter) Write([]byte) (int, error) {
	return 0, fmt.Errorf("synthetic audit sink failure")
}

func TestTelemetrySinkFailureIsObservableWithoutChangingDecision(t *testing.T) {
	s := testSentinel()
	s.logger = log.New(failingAuditWriter{}, "", 0)
	r := authTestRequest()
	r.Header.Set("X-Mirage-Client", "192.0.2.50")
	r.Header.Set("X-Mirage-URI", "/")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Header().Get("X-Mirage-Decision") != "allow" {
		t.Fatalf("telemetry failure changed policy result: status=%d decision=%q", w.Code, w.Header().Get("X-Mirage-Decision"))
	}
	if got := s.rateMetrics().TelemetryFailures; got != 1 {
		t.Fatalf("telemetry write failures = %d, want 1", got)
	}
}

func TestAuditIdentifierNormalizesUnsafeInput(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  string
	}{
		{value: "edge-2_3.4", want: "edge-2_3.4"},
		{value: "unsafe value", want: "unavailable"},
		{value: "", want: "unavailable"},
	} {
		if got := auditIdentifier(tc.value); got != tc.want {
			t.Errorf("auditIdentifier(%q) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestLargeBodyUploadIsScored(t *testing.T) {
	s := testSentinel()
	// Small body: no body-size signal.
	score, reasons := s.score("198.51.100.1", "/", "", "", "browser", 100)
	if containsReason(reasons, "large_body_upload") {
		t.Fatalf("small body should not trigger large_body_upload: reasons=%v", reasons)
	}
	if score != 0 {
		t.Fatalf("small body should score 0: score=%d", score)
	}

	// Body over 1 MiB: large_body_upload adds 25 points.
	score, reasons = s.score("198.51.100.1", "/", "", "", "browser", 2<<20)
	if !containsReason(reasons, "large_body_upload") {
		t.Fatalf("large body should trigger large_body_upload: reasons=%v", reasons)
	}
	if score != 25 {
		t.Fatalf("large body should score 25: score=%d", score)
	}

	// Just below 1 MiB boundary: no signal.
	score, reasons = s.score("198.51.100.1", "/", "", "", "browser", (1<<20)-1)
	if containsReason(reasons, "large_body_upload") {
		t.Fatalf("sub-1 MiB body should not trigger large_body_upload: reasons=%v", reasons)
	}

	// Exactly 1 MiB boundary: triggers large_body_upload.
	score, reasons = s.score("198.51.100.1", "/", "", "", "browser", 1<<20)
	if !containsReason(reasons, "large_body_upload") {
		t.Fatalf("1 MiB body should trigger large_body_upload: reasons=%v", reasons)
	}
}

func TestLargeBodyWithSensitivePathCrossesThreshold(t *testing.T) {
	s := testSentinel()
	// Sensitive path (35) + large body (25) = 60, at threshold.
	score, reasons := s.score("198.51.100.1", "/.env", "/.env", "", "browser", 2<<20)
	if score < s.cfg.Threshold {
		t.Fatalf("sensitive path + large body should cross threshold: score=%d want>=%d", score, s.cfg.Threshold)
	}
	if !containsReason(reasons, "sensitive_path_probe") || !containsReason(reasons, "large_body_upload") {
		t.Fatalf("expected both signals: reasons=%v score=%d", reasons, score)
	}
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}
