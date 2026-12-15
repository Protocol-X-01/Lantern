package demo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const testGatewayToken = "demo-gateway-test-token-012345678901"

func testRequest(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
	return r
}

func TestSyntheticRequestJourney(t *testing.T) {
	h := NewJourney(testGatewayToken).Handler()
	create := testRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(`{"kind":"payment-status"}`))
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	h.ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("submit status = %d, body=%s", created.Code, created.Body)
	}
	var receipt struct {
		Reference string `json:"reference"`
		Status    string `json:"status"`
		Token     string `json:"receipt_token"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if len(receipt.Reference) != 32 || len(receipt.Token) != 64 || receipt.Status != "received" ||
		created.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("submit response missing a valid receipt or no-store")
	}
	check := testRequest(http.MethodGet, "/api/requests/"+receipt.Reference, nil)
	check.Header.Set("Authorization", "Bearer "+receipt.Token)
	checked := httptest.NewRecorder()
	h.ServeHTTP(checked, check)
	if checked.Code != http.StatusOK || !bytes.Contains(checked.Body.Bytes(), []byte(`"kind":"payment-status"`)) ||
		bytes.Contains(checked.Body.Bytes(), []byte(receipt.Token)) || checked.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected authenticated status response: HTTP %d", checked.Code)
	}
	for _, tc := range []struct {
		name, target string
		headers      []string
	}{
		{"missing", receipt.Reference, nil},
		{"wrong", receipt.Reference, []string{"Bearer " + strings.Repeat("0", 64)}},
		{"ambiguous", receipt.Reference, []string{"Bearer " + receipt.Token, "Bearer " + receipt.Token}},
		{"unknown reference", strings.Repeat("0", 32), []string{"Bearer " + receipt.Token}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testRequest(http.MethodGet, "/api/requests/"+tc.target, nil)
			for _, header := range tc.headers {
				r.Header.Add("Authorization", header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" ||
				w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("expected generic uncached 404, got %d", w.Code)
			}
		})
	}
}

func TestRejectsMalformedAndUnknownRequestFields(t *testing.T) {
	h := NewJourney(testGatewayToken).Handler()
	for _, body := range []string{`{`, `{"kind":""}`, `{"kind":"x","name":"someone"}`} {
		r := testRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("body %s: status=%d", body, w.Code)
		}
	}
}

func TestSyntheticRequestStoreEvictsOldestEntryWhenBounded(t *testing.T) {
	j := NewJourney(testGatewayToken)
	for i := 0; i < maxSyntheticRequests; i++ {
		reference := fmt.Sprintf("%04x", i)
		j.requests[reference] = requestRecord{kind: "payment-status"}
		j.requestOrder = append(j.requestOrder, reference)
	}
	w := httptest.NewRecorder()
	r := testRequest(http.MethodPost, "/api/requests", bytes.NewBufferString(`{"kind":"payment-status"}`))
	j.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusAccepted || len(j.requests) != maxSyntheticRequests || len(j.requestOrder) != maxSyntheticRequests {
		t.Fatalf("full store response = %d entries=%d order=%d, want accepted and bounded", w.Code, len(j.requests), len(j.requestOrder))
	}
	if _, retained := j.requests["0000"]; retained {
		t.Fatal("oldest synthetic reference should be evicted at the fixed capacity")
	}
	var receipt struct{ Reference string }
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil || receipt.Reference == "" {
		t.Fatalf("new bounded-store receipt = %+v err=%v", receipt, err)
	}
	if _, retained := j.requests[receipt.Reference]; !retained {
		t.Fatal("newest synthetic reference should remain retrievable")
	}
}

func TestConcurrentSubmissionRetriesReturnTheSameReceipt(t *testing.T) {
	j := NewJourney(testGatewayToken)
	handler := j.Handler()
	key := strings.Repeat("1a", 32)
	submit := func(kind string, keys ...string) *httptest.ResponseRecorder {
		r := testRequest(http.MethodPost, "/api/requests", strings.NewReader(kind))
		for _, value := range keys {
			r.Header.Add("Idempotency-Key", value)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, keys := range [][]string{{""}, {"short"}, {strings.Repeat("z", 64)}, {strings.ToUpper(key)}, {key, key}} {
		if result := submit(`{"kind":"payment-status"}`, keys...); result.Code != http.StatusBadRequest {
			t.Fatal("malformed retry key did not return 400")
		}
	}
	const callers = 16
	var group sync.WaitGroup
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, callers)
	for i := 0; i < callers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- submit(`{"kind":"payment-status"}`, key)
		}()
	}
	close(start)
	group.Wait()
	close(results)
	var receiptResponse string
	created := 0
	for result := range results {
		if result.Code != http.StatusAccepted || result.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected retry response: %d", result.Code)
		}
		switch result.Header().Get("Idempotency-Replayed") {
		case "false":
			created++
		case "true":
		default:
			t.Fatal("keyed submission lacked a replay marker")
		}
		if receiptResponse == "" {
			receiptResponse = result.Body.String()
		} else if result.Body.String() != receiptResponse {
			t.Fatal("concurrent retry returned a different receipt")
		}
	}
	if result := submit(`{"kind":"general-status"}`, key); result.Code != http.StatusConflict {
		t.Fatalf("changed-payload retry status = %d", result.Code)
	}
	if created != 1 || len(j.requests) != 1 || len(j.requestOrder) != 1 || len(j.retries) != 1 {
		t.Fatal("retries or rejected requests changed the store size")
	}
	var receipt struct {
		Reference string `json:"reference"`
		Token     string `json:"receipt_token"`
	}
	if err := json.Unmarshal([]byte(receiptResponse), &receipt); err != nil {
		t.Fatal(err)
	}
	r := testRequest(http.MethodGet, "/api/requests/"+receipt.Reference, nil)
	r.Header.Set("Authorization", "Bearer "+receipt.Token)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("recovered receipt did not authorize status lookup: %d", w.Code)
	}
}

func TestRetryIndexEvictsWithSyntheticRequest(t *testing.T) {
	j := NewJourney(testGatewayToken)
	key := bytes.Repeat([]byte{0xa5}, 32)
	first, _, status, _ := j.accept("payment-status", key)
	if status != http.StatusAccepted {
		t.Fatalf("original request status = %d", status)
	}
	for i := 0; i < maxSyntheticRequests; i++ {
		if _, _, status, _ := j.accept("payment-status", nil); status != http.StatusAccepted {
			t.Fatalf("fill request status = %d", status)
		}
	}
	if _, exists := j.requests[first]; exists || len(j.retries) != 0 {
		t.Fatal("retention did not evict both the request and its retry entry")
	}
	next, _, status, replayed := j.accept("payment-status", key)
	if status != http.StatusAccepted || replayed || next == first || len(j.requests) != maxSyntheticRequests {
		t.Fatal("post-eviction retry did not create a new bounded record")
	}
}

func TestUnknownPathDoesNotReturnLandingPage(t *testing.T) {
	w := httptest.NewRecorder()
	r := testRequest(http.MethodGet, "/wp-admin/", nil)
	NewJourney(testGatewayToken).Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown path response = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestOriginRejectsDirectCallWithoutGatewayCredential(t *testing.T) {
	h := NewJourney(testGatewayToken).Handler()
	for _, path := range []string{"/", "/journey", "/api/requests"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if path == "/api/requests" {
			r.Method = http.MethodPost
			r.Body = io.NopCloser(bytes.NewBufferString(`{"kind":"payment-status"}`))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("direct origin request %s status=%d, want 403", path, w.Code)
		}
	}
}
