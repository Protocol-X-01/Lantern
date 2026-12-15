package demo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Journey is an in-memory synthetic public-service request desk. It accepts no
// real personal data and is intended only for local continuity exercises.
type Journey struct {
	mu           sync.RWMutex
	requests     map[string]requestRecord
	retries      map[[sha256.Size]byte]string
	requestOrder []string
	gatewayToken string
}

const maxSyntheticRequests = 4096

type requestRecord struct {
	kind        string
	receiptSHA  [sha256.Size]byte
	retryDigest *[sha256.Size]byte
}

func NewJourney(gatewayToken string) *Journey {
	return &Journey{
		requests:     make(map[string]requestRecord),
		retries:      make(map[[sha256.Size]byte]string),
		gatewayToken: gatewayToken,
	}
}

func (j *Journey) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><title>MIRAGE protected service</title><h1>Protected demo service</h1><p>Submit and check a synthetic service request at <code>/journey</code>.</p>`)
	})
	mux.HandleFunc("GET /journey", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Service request demo</title><h1>Request a service update</h1><form id="request"><label>Request type <input name="kind" required maxlength="48" value="payment-status"></label><button>Submit synthetic request</button></form><pre id="result" aria-live="polite"></pre>
<script>
const result = document.querySelector('#result');
document.querySelector('#request').onsubmit = async event => {
  event.preventDefault();
  try {
    const kind = new FormData(event.target).get('kind');
    const response = await fetch('/api/requests', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({kind})
    });
    if (!response.ok) throw new Error('Submission failed (HTTP ' + response.status + ')');
    const {reference, receipt_token} = await response.json();
    const status = await fetch('/api/requests/' + encodeURIComponent(reference), {
      headers: {'Authorization': 'Bearer ' + receipt_token}
    });
    if (!status.ok) throw new Error('Status check failed (HTTP ' + status.status + ')');
    result.textContent = await status.text();
  } catch (error) {
    result.textContent = error.message;
  }
};
</script>`)
	})
	mux.HandleFunc("POST /api/requests", j.submit)
	mux.HandleFunc("GET /api/requests/{reference}", j.status)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Mirage-Gateway-Key")), []byte(j.gatewayToken)) != 1 {
			http.Error(w, "gateway authentication required", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (j *Journey) submit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Kind string `json:"kind"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil || strings.TrimSpace(input.Kind) == "" || len(input.Kind) > 48 {
		http.Error(w, "invalid synthetic request", http.StatusBadRequest)
		return
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		http.Error(w, "invalid synthetic request", http.StatusBadRequest)
		return
	}
	var retryKey []byte
	if values := r.Header.Values("Idempotency-Key"); len(values) > 0 {
		if len(values) != 1 || len(values[0]) != sha256.Size*2 {
			http.Error(w, "invalid idempotency key", http.StatusBadRequest)
			return
		}
		var err error
		retryKey, err = hex.DecodeString(values[0])
		if err != nil || hex.EncodeToString(retryKey) != values[0] {
			http.Error(w, "invalid idempotency key", http.StatusBadRequest)
			return
		}
	}
	reference, receipt, status, replayed := j.accept(strings.TrimSpace(input.Kind), retryKey)
	if status == http.StatusServiceUnavailable {
		http.Error(w, "request temporarily unavailable", status)
		return
	}
	if status != http.StatusAccepted {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if retryKey != nil {
		w.Header().Set("Idempotency-Replayed", strconv.FormatBool(replayed))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"reference": reference, "status": "received", "receipt_token": receipt})
}

func (j *Journey) accept(kind string, retryKey []byte) (reference string, receipt string, status int, replayed bool) {
	j.mu.Lock()
	defer j.mu.Unlock()

	var retryDigest *[sha256.Size]byte
	if retryKey != nil {
		digest := sha256.Sum256(retryKey)
		retryDigest = &digest
		if previous, exists := j.retries[digest]; exists {
			if j.requests[previous].kind != kind {
				return "", "", http.StatusConflict, false
			}
			return previous, j.retryReceipt(retryKey, previous), http.StatusAccepted, true
		}
	}

	var random [16 + sha256.Size]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", "", http.StatusServiceUnavailable, false
	}
	reference = hex.EncodeToString(random[:16])
	if _, exists := j.requests[reference]; exists {
		return "", "", http.StatusServiceUnavailable, false
	}
	receipt = hex.EncodeToString(random[16:])
	if retryDigest != nil {
		receipt = j.retryReceipt(retryKey, reference)
	}
	if len(j.requests) >= maxSyntheticRequests {
		oldest := j.requestOrder[0]
		if evicted := j.requests[oldest].retryDigest; evicted != nil {
			delete(j.retries, *evicted)
		}
		delete(j.requests, oldest)
		j.requestOrder = j.requestOrder[1:]
	}
	if retryDigest != nil {
		j.retries[*retryDigest] = reference
	}
	j.requests[reference] = requestRecord{kind: kind, receiptSHA: sha256.Sum256([]byte(receipt)), retryDigest: retryDigest}
	j.requestOrder = append(j.requestOrder, reference)
	return reference, receipt, http.StatusAccepted, false
}

// Recompute the same receipt for a retained retry without storing its plaintext.
func (j *Journey) retryReceipt(key []byte, reference string) string {
	mac := hmac.New(sha256.New, []byte(j.gatewayToken))
	mac.Write([]byte("mirage/demo/retry-receipt/v1\x00"))
	mac.Write(key)
	mac.Write([]byte(reference))
	return hex.EncodeToString(mac.Sum(nil))
}

func (j *Journey) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		http.NotFound(w, r)
		return
	}
	receipt, ok := strings.CutPrefix(auth[0], "Bearer ")
	if !ok || len(receipt) != sha256.Size*2 {
		http.NotFound(w, r)
		return
	}
	hash := sha256.Sum256([]byte(receipt))
	ref := r.PathValue("reference")
	j.mu.RLock()
	record, found := j.requests[ref]
	j.mu.RUnlock()
	if subtle.ConstantTimeCompare(hash[:], record.receiptSHA[:]) != 1 || !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"reference": ref, "kind": record.kind, "status": "received"})
}
