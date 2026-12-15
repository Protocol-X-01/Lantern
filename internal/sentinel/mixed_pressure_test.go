package sentinel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"mirage/internal/demo"
)

func TestMixedSyntheticRatePressurePreservesBenignJourneys(t *testing.T) {
	cfg := Config{
		Threshold: 60, Shadow: true, Limit: 2, RateScore: 25, Window: time.Minute,
		Key: []byte(strings.Repeat("k", 32)), GatewayToken: testGatewayToken,
	}
	const rotationWaves = 100
	const identitiesPerWave = 1_000
	hotPeers := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}
	const sharedPeer = "192.0.2.5"
	steps := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/journey"},
		{http.MethodPost, "/api/requests"},
		{http.MethodGet, "/api/requests/"},
	}

	for _, mode := range []string{"shadow", "enforce"} {
		t.Run(mode, func(t *testing.T) {
			cfg := cfg
			cfg.Shadow, cfg.Enforce = mode == "shadow", mode == "enforce"
			var audit bytes.Buffer
			s := newSentinel(cfg, &audit)
			start := time.Unix(0, 0)
			now := start
			s.now = func() time.Time { return now }
			handler := s.Handler()
			origin := demo.NewJourney(testGatewayToken).Handler()

			send := func(peer, method, path string, missingUA bool, wantScore int, wantRate, wantCapacity bool) {
				t.Helper()
				r := authTestRequest()
				r.Header.Set("X-Mirage-Client", peer)
				r.Header.Set("X-Mirage-Method", method)
				r.Header.Set("X-Mirage-URI", path)
				if method == http.MethodPost {
					r.Header.Set("X-Mirage-Content-Length", "25")
				}
				if missingUA {
					r.Header.Del("X-Mirage-UA")
				}
				audit.Reset()
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				var got event
				if err := json.Unmarshal(audit.Bytes(), &got); err != nil {
					t.Fatalf("decode authorization audit: %v", err)
				}
				if w.Code != http.StatusNoContent || w.Header().Get("X-Mirage-Decision") != "allow" ||
					w.Header().Get("X-Mirage-Fingerprint") != "" || got.Decision != "allow" ||
					got.WouldDecide != "allow" || got.Mode != mode || got.Score != wantScore ||
					slices.Contains(got.Reasons, "request_rate_threshold") != wantRate ||
					slices.Contains(got.Reasons, "rate_state_capacity_open") != wantCapacity ||
					slices.Contains(got.Reasons, "automation_or_missing_user_agent") != missingUA {
					t.Fatalf("%s score or outcome for %s: HTTP %d, audit=%+v", mode, method, w.Code, got)
				}
			}

			type journeyReceipt struct {
				Reference string `json:"reference"`
				Token     string `json:"receipt_token"`
				Status    string `json:"status"`
				Kind      string `json:"kind"`
			}
			advanceJourney := func(index int, peer string, receipt *journeyReceipt, established bool) {
				t.Helper()
				step := steps[index]
				path := step.path
				if index == 2 {
					path += receipt.Reference
				}
				score := 25
				if established {
					score += cfg.RateScore
				}
				send(peer, step.method, path, true, score, established, !established)

				// Exercise the local synthetic origin only after the policy allows.
				body := ""
				if index == 1 {
					body = `{"kind":"payment-status"}`
				}
				req := httptest.NewRequest(step.method, path, strings.NewReader(body))
				req.Header.Set("X-Mirage-Gateway-Key", testGatewayToken)
				if index == 2 {
					req.Header.Set("Authorization", "Bearer "+receipt.Token)
				}
				rec := httptest.NewRecorder()
				origin.ServeHTTP(rec, req)
				switch index {
				case 0:
					if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Submit synthetic request") {
						t.Fatalf("synthetic landing failed: HTTP %d", rec.Code)
					}
				case 1:
					if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), receipt) != nil ||
						len(receipt.Reference) != 32 || len(receipt.Token) != 64 || receipt.Status != "received" {
						t.Fatalf("synthetic submit did not issue a receipt: HTTP %d", rec.Code)
					}
				case 2:
					var status journeyReceipt
					if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &status) != nil ||
						status.Reference != receipt.Reference || status.Status != "received" || status.Kind != "payment-status" {
						t.Fatalf("synthetic receipt lookup failed: HTTP %d", rec.Code)
					}
				}
			}

			// These peers are active before the window fills. Seed the configured
			// rate allowance so their next requests exercise existing counters.
			for _, peer := range append(append([]string{}, hotPeers...), sharedPeer) {
				for range cfg.Limit {
					send(peer, http.MethodGet, "/journey", false, 0, false, false)
				}
			}
			for i := range maxRateClients - len(hotPeers) - 1 {
				send(fmt.Sprintf("2001:db8:1::%x", i), http.MethodGet, "/journey", false, 0, false, false)
			}

			for wave := range rotationWaves {
				for _, peer := range hotPeers {
					send(peer, http.MethodGet, "/journey", false, cfg.RateScore, true, false)
				}
				freshPeer := fmt.Sprintf("2001:db8:2::%x", wave)
				var existingReceipt, freshReceipt journeyReceipt
				for stepIndex := range steps {
					for i := stepIndex; i < identitiesPerWave; i += len(steps) {
						peer := fmt.Sprintf("2001:db8:3::%x:%x", wave, i)
						send(peer, http.MethodGet, "/journey", false, 0, false, true)
					}
					// Missing User-Agent adds an independent signal on both
					// populations. Only the established shared peer adds rate.
					advanceJourney(stepIndex, sharedPeer, &existingReceipt, true)
					advanceJourney(stepIndex, freshPeer, &freshReceipt, false)
				}
			}

			saturated := s.rateMetrics()
			wantOpen := uint64(rotationWaves * (identitiesPerWave + len(steps)))
			wantRate := uint64(rotationWaves * (len(hotPeers) + len(steps)))
			if saturated.Entries != maxRateClients || s.rates.expiry.Len() != maxRateClients ||
				saturated.CapacityOpenTotal != wantOpen || saturated.RateThresholdTotal != wantRate ||
				saturated.PrunedEntriesTotal != 0 {
				t.Fatalf("unexpected saturated state: metrics=%+v expiry=%d", saturated, s.rates.expiry.Len())
			}

			const recoveringPeer = "2001:db8:4::1"
			now = start.Add(cfg.Window - time.Nanosecond)
			send(recoveringPeer, http.MethodGet, "/journey", true, 25, false, true)
			now = start.Add(cfg.Window)
			send(recoveringPeer, http.MethodGet, "/journey", true, 25, false, false)
			send(recoveringPeer, http.MethodPost, "/api/requests", true, 25, false, false)
			send(recoveringPeer, http.MethodGet, "/api/requests/demo-reference", true, 25+cfg.RateScore, true, false)

			recovered := s.rateMetrics()
			if recovered.Entries != maxRateClients-maxRatePrunePerRequest+1 ||
				s.rates.expiry.Len() != recovered.Entries || recovered.CapacityOpenTotal != wantOpen+1 ||
				recovered.PrunedEntriesTotal != maxRatePrunePerRequest || recovered.RateThresholdTotal != wantRate+1 {
				t.Fatalf("unexpected state after expiry: metrics=%+v expiry=%d", recovered, s.rates.expiry.Len())
			}
			t.Logf("rotated=%d completed_journeys=%d benign_requests=%d hot_peer_rate_signals=%d capacity_open=%d peak_entries=%d expired_pruned=%d benign_divert_or_deny=0",
				rotationWaves*identitiesPerWave, rotationWaves*2, rotationWaves*2*len(steps), rotationWaves*len(hotPeers),
				saturated.CapacityOpenTotal, saturated.Entries, recovered.PrunedEntriesTotal)
		})
	}
}
