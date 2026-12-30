package sentinel

import (
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mirage/internal/secret"
)

type Config struct {
	Threshold    int
	Shadow       bool
	Enforce      bool
	Key          []byte
	GatewayToken string
	BuildID      string
	Limit        int
	RateScore    int
	Window       time.Duration
	Mines        [][32]byte
	// AuditPath, when set, marks emitted events as hash-chained retained
	// copies. The process must also write those events to that path.
	// Docker stdout retention stays local-not-evidentiary when this is empty.
	AuditPath string

	// EncryptedGatewayToken, when set, holds an AES-GCM encrypted gateway
	// token produced by secret.Encrypt. Decrypted at startup using the key
	// from MIRAGE_TOKEN_KEY. When empty, MIRAGE_GATEWAY_TOKEN is used instead.
	EncryptedGatewayToken string
}

const maxPathDecodeLayers = 64

const (
	actionAllow = iota
	actionDeceive
	actionDeny
	actionCount
)

var actionLabels = [actionCount]string{"allow", "deceive", "deny"}

// policySchemaVersion is deliberately explicit rather than a source hash. It
// must change whenever scoring signals, weights, decoding behavior, or routing
// eligibility semantics change, making policy identity meaningful across
// reviewed builds without exposing source or secrets in telemetry.
const policySchemaVersion = "mirage-policy-schema-v4"

type Sentinel struct {
	cfg                    Config
	mu                     sync.Mutex
	rates                  rateTable
	logger                 *log.Logger
	audit                  *auditQueue
	telemetryDropped       atomic.Uint64
	now                    func() time.Time
	rateCapacityOpenTotal  uint64
	ratePrunedEntriesTotal uint64
	rateThresholdTotal     uint64
	telemetryWriteFailures uint64
	policyID               string
	policyDecisions        [actionCount]atomic.Uint64
	auditMu                sync.Mutex
	chainSeq               uint64
	chainPrev              string
	retention              string
	pendingDropDefects     atomic.Uint64
	pendingWriteDefects    atomic.Uint64
	recordedDefects        atomic.Uint64
	caseDefective          atomic.Bool
}

type rateMetricSnapshot struct {
	Entries            int
	CapacityOpenTotal  uint64
	PrunedEntriesTotal uint64
	RateThresholdTotal uint64
	TelemetryFailures  uint64
}
type event struct {
	Time         string   `json:"time"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
	Score        int      `json:"score"`
	Reasons      []string `json:"reasons"`
	Decision     string   `json:"decision"`
	Mode         string   `json:"mode"`
	WouldDecide  string   `json:"would_decide"`
	RequestID    string   `json:"request_id"`
	PolicyID     string   `json:"policy_id"`
	PolicySchema string   `json:"policy_schema_version"`
	BuildID      string   `json:"build_id"`
	Kind         string   `json:"kind"`
	Retention    string   `json:"retention"`
	Seq          uint64   `json:"seq"`
	PrevHash     string   `json:"prev_hash"`
	EventHash    string   `json:"event_hash,omitempty"`
	Dropped      uint64   `json:"dropped,omitempty"`
	WriteFails   uint64   `json:"write_failures,omitempty"`
}

func New(c Config, out io.Writer) *Sentinel {
	s := newSentinel(c, out)
	s.audit = &auditQueue{events: make(chan event, auditQueueCapacity), done: make(chan struct{})}
	go func() {
		defer close(s.audit.done)
		for e := range s.audit.events {
			s.writeAudit(e)
		}
		s.flushCaseDefects()
	}()
	return s
}

func newSentinel(c Config, out io.Writer) *Sentinel {
	if c.BuildID == "" {
		c.BuildID = "local-unversioned"
	}
	retention := retentionLocal
	if c.AuditPath != "" {
		retention = retentionHashChained
	}
	return &Sentinel{cfg: c, rates: rateTable{clients: make(map[string]*list.Element)}, logger: log.New(out, "", 0), now: time.Now, policyID: policyID(c), chainPrev: genesisHash, retention: retention}
}
func (s *Sentinel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/auth", s.auth)
	mux.HandleFunc("/metrics", s.metrics)
	return mux
}
func (s *Sentinel) auth(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" {
		http.Error(w, "unsupported auth method", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "gateway authentication required", http.StatusForbidden)
		return
	}
	// NGINX supplies these values via auth_request headers. Never trust client supplied forwarded headers here.
	client := strings.TrimSpace(r.Header.Get("X-Mirage-Client"))
	if ip := net.ParseIP(client); ip == nil {
		client = "unknown"
	}
	path := r.Header.Get("X-Mirage-URI")
	parsed, err := url.ParseRequestURI(path)
	rawPath := ""
	if err != nil {
		path = "/"
	} else {
		rawPath = parsed.EscapedPath()
		path = parsed.Path
	}
	query := ""
	if err == nil {
		query = parsed.RawQuery
	}
	ua := r.Header.Get("X-Mirage-UA")
	bodySize := 0
	if cl := r.Header.Get("X-Mirage-Content-Length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n >= 0 {
			bodySize = n
		}
	}
	score, reasons := s.score(client, path, rawPath, query, ua, bodySize)
	if fn, fr := framingScore(r.Header.Get("X-Mirage-Client-Content-Length"), r.Header.Get("X-Mirage-Transfer-Encoding")); fn > 0 {
		score += fn
		reasons = append(reasons, fr...)
		if score > 100 {
			score = 100
		}
	}
	threshold := score >= s.cfg.Threshold
	would := actionAllow
	deceptionEligible := eligibleForDeception(
		r.Header.Get("X-Mirage-Method"),
		r.Header.Get("X-Mirage-Content-Length"),
		r.Header.Get("X-Mirage-Transfer-Encoding"),
	)
	fp := ""
	if threshold {
		fp = s.fingerprint(client, ua)
		if deceptionEligible {
			would = actionDeceive
		} else {
			reasons = append(reasons, "unsafe_method_or_body_no_deception")
			would = actionDeny
		}
	}
	if mineHit(s.cfg.Mines, mineCandidates(r.Header.Get("X-Mirage-Presented"), r.Header.Get("X-Mirage-Presented-Key"), query)) {
		reasons = append(reasons, "minefield")
		if fp == "" {
			fp = s.fingerprint(client, ua)
		}
		if deceptionEligible {
			would = actionDeceive
		} else if would != actionDeny {
			reasons = append(reasons, "unsafe_method_or_body_no_deception")
			would = actionDeny
		}
	}
	decision := actionLabels[s.effectiveAction(would)]
	s.policyDecisions[would].Add(1)
	s.emit(event{
		Time:         time.Now().UTC().Format(time.RFC3339Nano),
		Fingerprint:  fp,
		Score:        score,
		Reasons:      reasons,
		Decision:     decision,
		Mode:         mode(s.cfg),
		WouldDecide:  actionLabels[would],
		RequestID:    auditIdentifier(r.Header.Get("X-Mirage-Request-ID")),
		PolicyID:     s.policyID,
		PolicySchema: policySchemaVersion,
		BuildID:      s.cfg.BuildID,
		Kind:         auditKindRequest,
	})
	w.Header().Set("X-Mirage-Decision", decision)
	w.Header().Set("X-Mirage-Score", strconv.Itoa(score))
	w.Header().Set("X-Mirage-Fingerprint", fp)
	if decision == "deny" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Sentinel) effectiveAction(would int) int {
	if s.cfg.Enforce && !s.cfg.Shadow {
		return would
	}
	return actionAllow
}

// eligibleForDeception is deliberately conservative. A decoy must not receive
// a request with data-bearing semantics, because future real-service requests
// can contain credentials or personal data. The core gateway supplies these
// values from its parsed request, not client-controlled MIRAGE headers.
func eligibleForDeception(method, contentLength, transferEncoding string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	if contentLength != "" && contentLength != "0" {
		return false
	}
	return strings.TrimSpace(transferEncoding) == ""
}

func (s *Sentinel) authorized(r *http.Request) bool {
	// The edge-to-core ingress credential must never cross into the Sentinel
	// control plane. Reject it defensively so an NGINX header-forwarding
	// regression fails closed instead of exposing a reusable core credential.
	if r.Header.Get("X-Mirage-Ingress-Key") != "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Mirage-Gateway-Key")), []byte(s.cfg.GatewayToken)) == 1
}

func (s *Sentinel) metrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "unsupported metrics method", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "gateway authentication required", http.StatusForbidden)
		return
	}
	m := s.rateMetrics()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP mirage_sentinel_rate_entries Current number of tracked rate identities.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_rate_entries gauge\nmirage_sentinel_rate_entries %d\n", m.Entries)
	fmt.Fprintf(w, "# HELP mirage_sentinel_rate_capacity_open_total Requests whose new identity could not be tracked because the bounded table was full.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_rate_capacity_open_total counter\nmirage_sentinel_rate_capacity_open_total %d\n", m.CapacityOpenTotal)
	fmt.Fprintf(w, "# HELP mirage_sentinel_rate_pruned_entries_total Expired rate identities removed under capacity pressure.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_rate_pruned_entries_total counter\nmirage_sentinel_rate_pruned_entries_total %d\n", m.PrunedEntriesTotal)
	fmt.Fprintf(w, "# HELP mirage_sentinel_rate_threshold_total Requests that exceeded the configured per-identity rate threshold.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_rate_threshold_total counter\nmirage_sentinel_rate_threshold_total %d\n", m.RateThresholdTotal)
	fmt.Fprintf(w, "# HELP mirage_sentinel_telemetry_write_failures_total Audit events that could not be written to the configured local sink.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_telemetry_write_failures_total counter\nmirage_sentinel_telemetry_write_failures_total %d\n", m.TelemetryFailures)
	fmt.Fprintln(w, "# HELP mirage_sentinel_telemetry_dropped_total Audit events rejected because the local queue was full or closed. Each drop is a case defect.")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_telemetry_dropped_total counter\nmirage_sentinel_telemetry_dropped_total %d\n", s.telemetryDropped.Load())
	fmt.Fprintln(w, "# HELP mirage_sentinel_audit_case_defective Whether a drop or write failure has made this process's request log incomplete for reconstruction.")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_audit_case_defective gauge\nmirage_sentinel_audit_case_defective %d\n", boolMetric(s.caseDefective.Load()))
	fmt.Fprintln(w, "# HELP mirage_sentinel_audit_case_defects_total Case-defect events written into the hash-chained audit log.")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_audit_case_defects_total counter\nmirage_sentinel_audit_case_defects_total %d\n", s.recordedDefects.Load())
	fmt.Fprintln(w, "# HELP mirage_sentinel_policy_decisions_total Completed Sentinel policy evaluations by effective and would-enforce decision.")
	fmt.Fprintln(w, "# TYPE mirage_sentinel_policy_decisions_total counter")
	for action, label := range actionLabels {
		fmt.Fprintf(w, "mirage_sentinel_policy_decisions_total{mode=%q,decision=%q,would_decide=%q} %d\n",
			mode(s.cfg), actionLabels[s.effectiveAction(action)], label, s.policyDecisions[action].Load())
	}
	fmt.Fprintf(w, "# HELP mirage_sentinel_policy_info Non-secret Sentinel build and deterministic policy identity.\n")
	fmt.Fprintf(w, "# TYPE mirage_sentinel_policy_info gauge\nmirage_sentinel_policy_info{build_id=%q,policy_id=%q,policy_schema_version=%q} 1\n", s.cfg.BuildID, s.policyID, policySchemaVersion)
}

func (s *Sentinel) rateMetrics() rateMetricSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return rateMetricSnapshot{
		Entries:            len(s.rates.clients),
		CapacityOpenTotal:  s.rateCapacityOpenTotal,
		PrunedEntriesTotal: s.ratePrunedEntriesTotal,
		RateThresholdTotal: s.rateThresholdTotal,
		TelemetryFailures:  s.telemetryWriteFailures,
	}
}

func (s *Sentinel) score(client, path, rawPath, query, ua string, bodySize int) (int, []string) {
	var n int
	reasons := []string{}
	add := func(points int, reason string) { n += points; reasons = append(reasons, reason) }
	if hasSensitivePath(path, rawPath) {
		add(35, "sensitive_path_probe")
	}
	if hasEncodedTraversal(rawPath) {
		add(60, "encoded_path_probe")
	} else if hasLiteralTraversal(path, rawPath) {
		add(60, "path_traversal")
	}
	if hasSensitiveQuery(query) {
		add(35, "sensitive_query_probe")
	}
	if ua == "" || strings.Contains(strings.ToLower(ua), "sqlmap") || strings.Contains(strings.ToLower(ua), "nikto") || strings.Contains(strings.ToLower(ua), "masscan") {
		add(25, "automation_or_missing_user_agent")
	}
	// Large uploads are common in exfiltration and destructive attacks.
	if bodySize >= 1<<20 { // 1 MiB or larger
		add(25, "large_body_upload")
	}
	s.mu.Lock()
	thresholdExceeded, tracked, pruned := s.rates.observe(client, s.now(), s.cfg.Window, s.cfg.Limit)
	s.ratePrunedEntriesTotal += pruned
	if !tracked {
		s.rateCapacityOpenTotal++
		s.mu.Unlock()
		return n, append(reasons, "rate_state_capacity_open")
	}
	if thresholdExceeded {
		s.rateThresholdTotal++
	}
	s.mu.Unlock()
	if thresholdExceeded {
		add(s.cfg.RateScore, "request_rate_threshold")
	}
	if n > 100 {
		n = 100
	}
	return n, reasons
}

// framingScore scores request-framing anomalies that hide or conflict about
// body size, using the client's original framing as observed at the edge.
// Chunked transfer encoding carries no Content-Length, so it bypasses
// Content-Length-based upload scoring; a request carrying both Content-Length
// and Transfer-Encoding is a classic request-smuggling precursor. Both
// signals stay below the default threshold on their own.
func framingScore(contentLength, transferEncoding string) (int, []string) {
	te := strings.ToLower(strings.TrimSpace(transferEncoding))
	cl := strings.TrimSpace(contentLength)
	if te != "" && cl != "" {
		// At the default threshold on its own. A smuggling precursor must not
		// wait for a second weak signal before enforcement can deny it.
		return 60, []string{"ambiguous_framing_headers"}
	}
	if te != "" {
		return 10, []string{"chunked_upload"}
	}
	return 0, nil
}

func hasLiteralTraversal(path, rawPath string) bool {
	return pathHasDotDot(path) || pathHasDotDot(rawPath)
}

func pathHasDotDot(value string) bool {
	for _, segment := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return true
		}
	}
	return false
}

func hasEncodedTraversal(rawPath string) bool {
	candidate := rawPath
	for i := 0; i < maxPathDecodeLayers; i++ {
		decoded, err := url.PathUnescape(candidate)
		if err != nil || decoded == candidate {
			return false
		}
		for _, segment := range strings.Split(decoded, "/") {
			if segment == ".." || segment == "..%2f" || segment == "..%5c" {
				return true
			}
			if strings.Contains(segment, "%2e%2e") || strings.Contains(segment, "%252e%252e") {
				return true
			}
		}
		candidate = decoded
	}
	// Treat still-encoded input beyond the work limit as suspicious. This keeps
	// inspection bounded without letting deeper nesting evade the detector.
	decoded, err := url.PathUnescape(candidate)
	return err == nil && decoded != candidate
}

func hasSensitivePath(path, rawPath string) bool {
	if containsSensitivePath(path) {
		return true
	}
	candidate := rawPath
	for i := 0; i < maxPathDecodeLayers; i++ {
		decoded, err := url.PathUnescape(candidate)
		if err != nil || decoded == candidate {
			return false
		}
		if containsSensitivePath(decoded) {
			return true
		}
		candidate = decoded
	}
	decoded, err := url.PathUnescape(candidate)
	return err == nil && decoded != candidate
}

func containsSensitivePath(candidate string) bool {
	lower := strings.ToLower(candidate)
	for _, needle := range []string{"/.env", "/wp-admin", "/wp-login", "/phpmyadmin", "/..", "/.git", "/actuator", "/config", "/admin", "/console", "/manager", "/status", "/metrics", "/web-inf", "/meta-inf", "/etc/passwd", "/etc/shadow"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func hasSensitiveQuery(rawQuery string) bool {
	candidate := rawQuery
	for i := 0; i < maxPathDecodeLayers; i++ {
		if containsSensitivePath(candidate) {
			return true
		}
		decoded, err := url.QueryUnescape(candidate)
		if err != nil || decoded == candidate {
			return false
		}
		candidate = decoded
	}
	if containsSensitivePath(candidate) {
		return true
	}
	decoded, err := url.QueryUnescape(candidate)
	return err == nil && decoded != candidate
}
func (s *Sentinel) fingerprint(client, ua string) string {
	m := hmac.New(sha256.New, s.cfg.Key)
	_, _ = m.Write([]byte(client + "\x00" + ua))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func policyID(c Config) string {
	material := fmt.Sprintf("policy_schema_version=%s;threshold=%d;shadow=%t;enforce=%t;limit=%d;rate_score=%d;window_ns=%d;mine_count=%d", policySchemaVersion, c.Threshold, c.Shadow, c.Enforce, c.Limit, c.RateScore, c.Window, len(c.Mines))
	sum := sha256.Sum256([]byte(material))
	return "sha256-" + hex.EncodeToString(sum[:8])
}

func auditIdentifier(value string) string {
	if validAuditIdentifier(value) {
		return value
	}
	return "unavailable"
}

func validAuditIdentifier(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}
func (s *Sentinel) writeAudit(e event) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.flushDropDefectsLocked()
	if s.sealAndWriteLocked(e) {
		s.flushWriteDefectsLocked()
	}
}

func boolMetric(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Sentinel) recordTelemetryWriteFailure() {
	s.mu.Lock()
	s.telemetryWriteFailures++
	s.mu.Unlock()
}

func mode(c Config) string {
	if c.Enforce {
		return "enforce"
	}
	return "shadow"
}
func ConfigFromEnv() (Config, error) {
	threshold, err := envInt("LANTERN_THRESHOLD", "MIRAGE_THRESHOLD", 60)
	if err != nil {
		return Config{}, err
	}
	limit, err := envInt("LANTERN_RATE_LIMIT", "MIRAGE_RATE_LIMIT", 30)
	if err != nil {
		return Config{}, err
	}
	rateScore, err := envInt("LANTERN_RATE_SCORE", "MIRAGE_RATE_SCORE", 25)
	if err != nil {
		return Config{}, err
	}
	windowSeconds, err := envInt("LANTERN_RATE_WINDOW_SECONDS", "MIRAGE_RATE_WINDOW_SECONDS", 10)
	if err != nil {
		return Config{}, err
	}
	window := time.Duration(windowSeconds) * time.Second
	if threshold < 1 || threshold > 100 || limit < 1 || limit > 1000000 || rateScore < 0 || rateScore >= threshold || windowSeconds < 1 || windowSeconds > 3600 {
		return Config{}, fmt.Errorf("invalid threshold, rate limit, or window")
	}
	key := envValue("LANTERN_HMAC_KEY", "MIRAGE_HMAC_KEY")
	if err := secret.Require("LANTERN_HMAC_KEY", key); err != nil {
		return Config{}, err
	}
	gatewayToken := envValue("LANTERN_GATEWAY_TOKEN", "MIRAGE_GATEWAY_TOKEN")
	encryptedGatewayToken := envValue("LANTERN_ENCRYPTED_GATEWAY_TOKEN", "MIRAGE_ENCRYPTED_GATEWAY_TOKEN")
	tokenKey := envValue("LANTERN_TOKEN_KEY", "MIRAGE_TOKEN_KEY")
	var decryptedToken string
	if encryptedGatewayToken != "" {
		if !strings.HasPrefix(encryptedGatewayToken, "enc:") {
			return Config{}, fmt.Errorf("LANTERN_ENCRYPTED_GATEWAY_TOKEN must contain an encrypted value")
		}
		if tokenKey == "" {
			return Config{}, fmt.Errorf("LANTERN_TOKEN_KEY is required when LANTERN_ENCRYPTED_GATEWAY_TOKEN is set")
		}
		if err := secret.Require("LANTERN_TOKEN_KEY", tokenKey); err != nil {
			return Config{}, err
		}
		if len(tokenKey) != 32 {
			return Config{}, fmt.Errorf("LANTERN_TOKEN_KEY must be exactly 32 bytes for AES-256-GCM")
		}
		decrypted, err := secret.Decrypt([]byte(tokenKey), encryptedGatewayToken)
		if err != nil {
			return Config{}, fmt.Errorf("failed to decrypt LANTERN_ENCRYPTED_GATEWAY_TOKEN: %w", err)
		}
		decryptedToken = decrypted
	} else {
		decryptedToken = gatewayToken
	}
	if err := secret.Require("LANTERN_GATEWAY_TOKEN", decryptedToken); err != nil {
		return Config{}, err
	}
	buildID, err := envAuditIdentifier("LANTERN_BUILD_ID", "MIRAGE_BUILD_ID", "local-unversioned")
	if err != nil {
		return Config{}, err
	}
	shadow, err := envBool("LANTERN_SHADOW", "MIRAGE_SHADOW", true)
	if err != nil {
		return Config{}, err
	}
	enforce, err := envBool("LANTERN_ENFORCE", "MIRAGE_ENFORCE", false)
	if err != nil {
		return Config{}, err
	}
	if shadow == enforce {
		return Config{}, fmt.Errorf("LANTERN_SHADOW and LANTERN_ENFORCE must be exactly one of true/false (shadow) or false/true (enforce)")
	}
	mines, err := parseMines(envValue("LANTERN_MINEFIELD_SHA256", "MIRAGE_MINEFIELD_SHA256"))
	if err != nil {
		return Config{}, err
	}
	auditPath := strings.TrimSpace(envValue("LANTERN_AUDIT_PATH", "MIRAGE_AUDIT_PATH"))
	if strings.ContainsRune(auditPath, 0) {
		return Config{}, fmt.Errorf("LANTERN_AUDIT_PATH is invalid")
	}
	return Config{Threshold: threshold, Shadow: shadow, Enforce: enforce, Key: []byte(key), GatewayToken: decryptedToken, BuildID: buildID, Limit: limit, RateScore: rateScore, Window: window, EncryptedGatewayToken: encryptedGatewayToken, Mines: mines, AuditPath: auditPath}, nil
}

func envValue(public, legacy string) string {
	if value := os.Getenv(public); value != "" {
		return value
	}
	return os.Getenv(legacy)
}

func envAuditIdentifier(public, legacy, fallback string) (string, error) {
	value := envValue(public, legacy)
	if value == "" {
		return fallback, nil
	}
	if !validAuditIdentifier(value) {
		return "", fmt.Errorf("%s must be 1-128 ASCII letters, digits, dots, underscores, or hyphens", public)
	}
	return value, nil
}
func envInt(public, legacy string, d int) (int, error) {
	value := envValue(public, legacy)
	if value == "" {
		return d, nil
	}
	v, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", public, err)
	}
	return v, nil
}
func envBool(public, legacy string, d bool) (bool, error) {
	v := envValue(public, legacy)
	if v == "" {
		return d, nil
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", public, err)
	}
	return parsed, nil
}
