package sentinel

import (
	"bytes"
	"crypto/sha256"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseMines(t *testing.T) {
	if mines, err := parseMines("  "); err != nil || mines != nil {
		t.Fatalf("empty list = %v, %v", mines, err)
	}
	one := sha256.Sum256([]byte("minefield-test-value-one"))
	two := sha256.Sum256([]byte("minefield-test-value-two"))
	raw := strings.ToUpper(hexEncode(one[:])) + ", " + hexEncode(two[:])
	mines, err := parseMines(raw)
	if err != nil || len(mines) != 2 || mines[0] != one || mines[1] != two {
		t.Fatalf("parsed %v, %v", mines, err)
	}
	if _, err = parseMines("abcd"); err == nil {
		t.Fatal("short digest accepted")
	}
	if _, err = parseMines(strings.Repeat(hexEncode(one[:])+",", maxMines)); err == nil {
		t.Fatal("oversized list accepted")
	}
}

func TestMinefieldArrayTripsWithoutLoggingTheValue(t *testing.T) {
	one := "minefield-test-value-one"
	two := "minefield-test-value-two"
	three := "minefield-test-value-three"
	s := testSentinel()
	s.cfg.Shadow = false
	s.cfg.Enforce = true
	s.cfg.Mines = [][32]byte{sha256.Sum256([]byte(one)), sha256.Sum256([]byte(two)), sha256.Sum256([]byte(three))}
	var out bytes.Buffer
	s.logger = log.New(&out, "", 0)

	trip := func(presented, key, uri, method, length string) *httptest.ResponseRecorder {
		t.Helper()
		out.Reset()
		r := authTestRequest()
		r.Header.Set("X-Mirage-Client", "192.0.2.9")
		r.Header.Set("X-Mirage-Method", method)
		r.Header.Set("X-Mirage-URI", uri)
		r.Header.Set("X-Mirage-Content-Length", length)
		r.Header.Set("X-Mirage-Presented", presented)
		r.Header.Set("X-Mirage-Presented-Key", key)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	bearer := trip("Bearer "+two, "", "/", http.MethodGet, "")
	if bearer.Code != http.StatusNoContent || bearer.Header().Get("X-Mirage-Decision") != "deceive" || !strings.Contains(out.String(), `"minefield"`) || strings.Contains(out.String(), two) {
		t.Fatalf("bearer mine = %d %s log=%s", bearer.Code, bearer.Header().Get("X-Mirage-Decision"), out.String())
	}
	key := trip("", one, "/", http.MethodGet, "")
	if key.Header().Get("X-Mirage-Decision") != "deceive" || strings.Contains(out.String(), one) {
		t.Fatalf("api-key mine decision=%s log=%s", key.Header().Get("X-Mirage-Decision"), out.String())
	}
	query := trip("", "", "/?token="+three, http.MethodGet, "")
	if query.Header().Get("X-Mirage-Decision") != "deceive" || strings.Contains(out.String(), three) {
		t.Fatalf("query mine decision=%s log=%s", query.Header().Get("X-Mirage-Decision"), out.String())
	}
	ordinary := trip("Bearer ordinary-client-credential", "", "/", http.MethodGet, "")
	if ordinary.Header().Get("X-Mirage-Decision") != "allow" || strings.Contains(out.String(), "minefield") {
		t.Fatalf("ordinary credential decision=%s log=%s", ordinary.Header().Get("X-Mirage-Decision"), out.String())
	}
	posted := trip("Bearer "+one, "", "/", http.MethodPost, "12")
	if posted.Code != http.StatusForbidden || posted.Header().Get("X-Mirage-Decision") != "deny" || !strings.Contains(out.String(), "minefield") {
		t.Fatalf("posted mine = %d %s log=%s", posted.Code, posted.Header().Get("X-Mirage-Decision"), out.String())
	}

	s.cfg.Shadow = true
	s.cfg.Enforce = false
	shadowed := trip("Bearer "+three, "", "/", http.MethodGet, "")
	if shadowed.Header().Get("X-Mirage-Decision") != "allow" || !strings.Contains(out.String(), `"would_decide":"deceive"`) || !strings.Contains(out.String(), "minefield") {
		t.Fatalf("shadow mine decision=%s log=%s", shadowed.Header().Get("X-Mirage-Decision"), out.String())
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
