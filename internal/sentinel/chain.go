package sentinel

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
	CaseDefect  bool
	Evidentiary bool
	LastHash    string
	Failure     string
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
	e.EventHash = hashEvent(e)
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

func hashEvent(e event) string {
	payload := e
	payload.EventHash = ""
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(e.PrevHash+"\n"), b...))
	return hex.EncodeToString(sum[:])
}

// VerifyChain checks a retained NDJSON copy of Sentinel events. An altered,
// removed, reordered, or truncated-middle event fails verification. A valid
// hash chain that contains a case-defect event is incomplete for reconstruction.
func VerifyChain(r io.Reader) (ChainReport, error) {
	report := ChainReport{Retention: retentionLocal, LastHash: genesisHash}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var prev = genesisHash
	var seq uint64
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			report.Failure = "event is not valid JSON"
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
		if e.EventHash == "" || e.EventHash != hashEvent(e) {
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
	report.HashValid = true
	report.Evidentiary = report.Retention == retentionHashChained && !report.CaseDefect
	return report, nil
}

func containsReason(reasons []string, want string) bool {
	for _, reason := range reasons {
		if reason == want {
			return true
		}
	}
	return false
}
