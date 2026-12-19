package sentinel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSharedPeerJourneyCalibration(t *testing.T) {
	t.Setenv("MIRAGE_HMAC_KEY", "secure-hmac-key-0123456789abcdef0123456789")
	t.Setenv("MIRAGE_GATEWAY_TOKEN", testGatewayToken)
	t.Setenv("MIRAGE_BUILD_ID", "")
	t.Setenv("MIRAGE_SHADOW", "true")
	t.Setenv("MIRAGE_ENFORCE", "false")
	t.Setenv("MIRAGE_THRESHOLD", "")
	t.Setenv("MIRAGE_RATE_LIMIT", "")
	t.Setenv("MIRAGE_RATE_WINDOW_SECONDS", "")

	type counts struct {
		rate, wouldDeny, wouldDeceive int
	}
	steps := []struct {
		name, method, path string
	}{
		{"landing", http.MethodGet, "/journey"},
		{"submit", http.MethodPost, "/api/requests"},
		{"lookup", http.MethodGet, "/api/requests/demo-reference"},
	}
	for _, tc := range []struct {
		name, score string
		shared      bool
		want        [3]counts
	}{
		{name: "separate_peers_default"},
		{name: "shared_peer_default", shared: true, want: [3]counts{{}, {rate: 2}, {rate: 16}}},
		{name: "shared_peer_raised_score", score: "35", shared: true, want: [3]counts{
			{}, {rate: 2, wouldDeny: 1}, {rate: 16, wouldDeceive: 8},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MIRAGE_RATE_SCORE", tc.score)
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			var audit bytes.Buffer
			s := newSentinel(cfg, nil)
			s.logger = log.New(&audit, "", 0)
			start := time.Unix(0, 0)
			now := start
			s.now = func() time.Time { return now }
			handler := s.Handler()
			send := func(step, client int) event {
				t.Helper()
				req := authTestRequest()
				req.Header.Set("X-Mirage-URI", steps[step].path)
				req.Header.Set("X-Mirage-Method", steps[step].method)
				if step == 1 {
					req.Header.Set("X-Mirage-Content-Length", "25")
				}
				if client%2 != 0 {
					req.Header.Del("X-Mirage-UA")
				}
				peer := "192.0.2.1"
				if !tc.shared {
					peer = fmt.Sprintf("192.0.2.%d", client+1)
				}
				req.Header.Set("X-Mirage-Client", peer)
				rec := httptest.NewRecorder()
				audit.Reset()
				handler.ServeHTTP(rec, req)
				var got event
				if err := json.Unmarshal(audit.Bytes(), &got); err != nil {
					t.Fatalf("decode decision event: %v", err)
				}
				if rec.Code != http.StatusNoContent || rec.Header().Get("X-Mirage-Decision") != "allow" ||
					got.Decision != "allow" || got.Mode != "shadow" {
					t.Fatalf("%s client %d: auth status=%d audit=%+v", steps[step].name, client, rec.Code, got)
				}
				return got
			}
			for i, step := range steps {
				var got counts
				for client := range 16 {
					ev := send(i, client)
					for _, reason := range ev.Reasons {
						if reason == "request_rate_threshold" {
							got.rate++
						}
					}
					switch ev.WouldDecide {
					case "allow":
					case "deny":
						got.wouldDeny++
					case "deceive":
						got.wouldDeceive++
					default:
						t.Fatalf("unexpected shadow decision %q", ev.WouldDecide)
					}
					now = now.Add(100 * time.Millisecond)
				}
				t.Logf("%s: requests=16 rate=%d would_deny=%d would_deceive=%d",
					step.name, got.rate, got.wouldDeny, got.wouldDeceive)
				if got != tc.want[i] {
					t.Errorf("%s: counts %+v, want %+v", step.name, got, tc.want[i])
				}
			}
			now = start.Add(cfg.Window)
			if got := send(1, 1); got.WouldDecide != "allow" || got.Score != 25 {
				t.Errorf("missing-UA submit at window expiry: score=%d would_decide=%s", got.Score, got.WouldDecide)
			}
		})
	}
}
