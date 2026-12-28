package sentinel

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	auditKindRequest     = "request"
	auditKindCaseDefect  = "case_defect"
	retentionLocal       = "local-not-evidentiary"
	retentionHashChained = "hash-chained"
	genesisHash          = "0000000000000000000000000000000000000000000000000000000000000000"
	reasonAuditQueueDrop = "audit_queue_drop"
	reasonAuditWriteFail = "audit_write_failure"
)

// ChainReport is the result of verifying a retained Sentinel NDJSON copy.
// HashValid means every retained event still matches the chain. CaseDefect
// means reconstruction is incomplete even when the retained hashes match.
type ChainReport struct {
	Events      int
	Defects     int
	Retention   string
	HashValid   bool
	Complete    bool
	CaseDefect  bool
	Evidentiary bool
	LastHash    string
	Failure     string
}

// VerifyOptions controls chain verification. Key is required. ExpectEvents and
// ExpectLastHash, when set, detect deletion of trailing events.
type VerifyOptions struct {
	Key            []byte
	ExpectEvents   int
	ExpectLastHash string
}

func (s *Sentinel) retentionLabel() string {
	if s.retention != "" {
		return s.retention
	}
	return retentionLocal
}

func (s *Sentinel) sealAndWriteLocked(e event) bool {
	if e.Kind == "" {
		e.Kind = auditKindRequest
	}
	if e.Retention == "" {
		e.Retention = s.retentionLabel()
	}
	if e.Reasons == nil {
		e.Reasons = []string{}
	}
	s.chainSeq++
	e.Seq = s.chainSeq
	e.PrevHash = s.chainPrev
	e.EventHash = hashEvent(s.cfg.Key, e)
	b, err := json.Marshal(e)
	if err != nil {
		s.chainSeq--
		s.noteSealFailure(e.Kind)
		return false
	}
	if err := s.logger.Output(2, string(b)); err != nil {
		s.chainSeq--
		s.noteSealFailure(e.Kind)
		return false
	}
	s.chainPrev = e.EventHash
	return true
}

func (s *Sentinel) noteSealFailure(kind string) {
	s.recordTelemetryWriteFailure()
	s.caseDefective.Store(true)
	if kind != auditKindCaseDefect {
		s.pendingWriteDefects.Add(1)
	}
}

func (s *Sentinel) recordDrop() {
	s.telemetryDropped.Add(1)
	s.pendingDropDefects.Add(1)
	s.caseDefective.Store(true)
}

func (s *Sentinel) flushCaseDefects() {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.flushCaseDefectsLocked()
}

func (s *Sentinel) flushCaseDefectsLocked() {
	s.flushDefectsLocked(true, true)
}

func (s *Sentinel) flushDropDefectsLocked() {
	s.flushDefectsLocked(true, false)
}

func (s *Sentinel) flushWriteDefectsLocked() {
	s.flushDefectsLocked(false, true)
}

func (s *Sentinel) flushDefectsLocked(includeDrops, includeWrites bool) {
	var drops, writes uint64
	if includeDrops {
		drops = s.pendingDropDefects.Load()
	}
	if includeWrites {
		writes = s.pendingWriteDefects.Load()
	}
	if drops == 0 && writes == 0 {
		return
	}
	reasons := make([]string, 0, 2)
	if drops > 0 {
		reasons = append(reasons, reasonAuditQueueDrop)
	}
	if writes > 0 {
		reasons = append(reasons, reasonAuditWriteFail)
	}
	ok := s.sealAndWriteLocked(event{
		Time:         s.now().UTC().Format(time.RFC3339Nano),
		Score:        0,
		Reasons:      reasons,
		Decision:     "defect",
		Mode:         mode(s.cfg),
		WouldDecide:  "defect",
		RequestID:    "unavailable",
		PolicyID:     s.policyID,
		PolicySchema: policySchemaVersion,
		BuildID:      s.cfg.BuildID,
		Kind:         auditKindCaseDefect,
		Dropped:      drops,
		WriteFails:   writes,
	})
	if !ok {
		return
	}
	if drops > 0 {
		s.pendingDropDefects.Add(^uint64(drops - 1))
	}
	if writes > 0 {
		s.pendingWriteDefects.Add(^uint64(writes - 1))
	}
	s.recordedDefects.Add(1)
}

func hashEvent(key []byte, e event) string {
	payload := e
	payload.EventHash = ""
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(e.PrevHash + "\n"))
	_, _ = mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func decodeCanonicalEvent(line string) (event, error) {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	var e event
	if err := dec.Decode(&e); err != nil {
		return event{}, err
	}
	if dec.More() {
		return event{}, fmt.Errorf("trailing JSON")
	}
	canonical, err := json.Marshal(e)
	if err != nil {
		return event{}, err
	}
	if string(canonical) != line {
		return event{}, fmt.Errorf("non-canonical event JSON")
	}
	return e, nil
}

// RestoreChain continues a retained hash chain after process restart.
func (s *Sentinel) RestoreChain(seq uint64, prev string) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.chainSeq = seq
	if prev == "" {
		prev = genesisHash
	}
	s.chainPrev = prev
}

// LoadChainHead verifies an existing retained copy and returns the sequence and
// last hash to resume. An empty copy starts a new chain.
func LoadChainHead(r io.Reader, key []byte) (uint64, string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, "", err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return 0, genesisHash, nil
	}
	report, err := VerifyChain(bytes.NewReader(data), VerifyOptions{Key: key})
	if err != nil {
		return 0, "", err
	}
	return uint64(report.Events), report.LastHash, nil
}

// VerifyChain checks a retained NDJSON copy of Sentinel events. An altered,
// removed, reordered, non-canonical, or truncated-middle event fails
// verification. Trailing deletion is detected only when ExpectEvents or
// ExpectLastHash is supplied from a separately retained head.
func VerifyChain(r io.Reader, opt VerifyOptions) (ChainReport, error) {
	report := ChainReport{Retention: retentionLocal, LastHash: genesisHash}
	if len(opt.Key) == 0 {
		report.Failure = "audit verification key is required"
		return report, fmt.Errorf("audit chain: %s", report.Failure)
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var prev = genesisHash
	var seq uint64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		e, err := decodeCanonicalEvent(line)
		if err != nil {
			report.Failure = "event is not canonical JSON"
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		seq++
		report.Events++
		if e.Seq != seq {
			report.Failure = fmt.Sprintf("sequence gap or reorder at event %d", report.Events)
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		if e.PrevHash != prev {
			report.Failure = fmt.Sprintf("previous hash mismatch at seq %d", e.Seq)
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		if e.EventHash == "" || e.EventHash != hashEvent(opt.Key, e) {
			report.Failure = fmt.Sprintf("event hash mismatch at seq %d", e.Seq)
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		if e.RequestID == "" {
			report.Failure = fmt.Sprintf("missing request_id at seq %d", e.Seq)
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		if e.Kind == auditKindRequest && e.Fingerprint == "" && (e.WouldDecide == "deceive" || e.WouldDecide == "deny" || e.Decision == "deceive" || e.Decision == "deny") {
			report.Failure = fmt.Sprintf("missing fingerprint on threshold-crossing seq %d", e.Seq)
			return report, fmt.Errorf("audit chain: %s", report.Failure)
		}
		if e.Kind == auditKindCaseDefect || containsReason(e.Reasons, reasonAuditQueueDrop) || containsReason(e.Reasons, reasonAuditWriteFail) {
			report.Defects++
			report.CaseDefect = true
		}
		if e.Retention != "" {
			report.Retention = e.Retention
		}
		prev = e.EventHash
		report.LastHash = e.EventHash
	}
	if err := scanner.Err(); err != nil {
		report.Failure = "could not read audit copy"
		return report, err
	}
	if report.Events == 0 {
		report.Failure = "audit copy is empty"
		return report, fmt.Errorf("audit chain: %s", report.Failure)
	}
	if opt.ExpectEvents > 0 && report.Events != opt.ExpectEvents {
		report.Failure = fmt.Sprintf("event count %d does not match expected %d", report.Events, opt.ExpectEvents)
		return report, fmt.Errorf("audit chain: %s", report.Failure)
	}
	if opt.ExpectLastHash != "" && report.LastHash != opt.ExpectLastHash {
		report.Failure = "last hash does not match the separately retained head"
		return report, fmt.Errorf("audit chain: %s", report.Failure)
	}
	report.HashValid = true
	report.Complete = opt.ExpectEvents > 0 && opt.ExpectLastHash != "" && report.Events == opt.ExpectEvents && report.LastHash == opt.ExpectLastHash
	report.Evidentiary = report.Retention == retentionHashChained && !report.CaseDefect && report.Complete
	return report, nil
}

// AppendOnlyFile writes retained audit bytes and rolls back a short or failed
// append so a later event cannot land on an unterminated fragment.
type AppendOnlyFile struct {
	File *os.File
}

func (f AppendOnlyFile) Write(p []byte) (int, error) {
	if f.File == nil {
		return 0, fmt.Errorf("audit file is closed")
	}
	off, err := f.File.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	n, err := f.File.Write(p)
	if err != nil || n != len(p) {
		_ = f.File.Truncate(off)
		if err == nil {
			err = io.ErrShortWrite
		}
		return n, err
	}
	return n, nil
}

func containsReason(reasons []string, want string) bool {
	for _, reason := range reasons {
		if reason == want {
			return true
		}
	}
	return false
}
