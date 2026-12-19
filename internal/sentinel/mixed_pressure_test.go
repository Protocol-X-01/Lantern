package sentinel

import (
	"fmt"
	"testing"
	"time"
)

func TestMixedSyntheticRatePressurePreservesBenignJourneys(t *testing.T) {
	cfg := Config{
		Threshold: 60, Shadow: true, Limit: 2, RateScore: 25, Window: time.Minute,
		Key: []byte("secure-hmac-key-0123456789abcdef0123456789"), GatewayToken: testGatewayToken,
	}
	s := newSentinel(cfg, nil)
	start := time.Unix(0, 0)
	s.now = func() time.Time { return start }

	// 1. Table stays bounded at maxRateClients under heavy identity churn.
	const churn = 100_000
	for i := 0; i < churn; i++ {
		peer := fmt.Sprintf("2001:db8::%x", i)
		_, _ = s.score(peer, "/", "", "", "browser")
	}
	if len(s.rates.clients) != maxRateClients {
		t.Fatalf("table exceeded bound: got %d entries, want %d", len(s.rates.clients), maxRateClients)
	}

	// 2. No identity bypasses rate scoring: capacity-open stays at zero.
	if s.rateMetrics().CapacityOpenTotal != 0 {
		t.Fatalf("capacity-open bypass under eviction: got %d, want 0", s.rateMetrics().CapacityOpenTotal)
	}

	// 3. An established peer at its rate limit crosses the threshold on next request.
	peer := "198.51.100.1"
	for range cfg.Limit {
		s.score(peer, "/", "", "", "browser")
	}
	score, _ := s.score(peer, "/", "", "", "browser")
	if score < cfg.RateScore {
		t.Fatalf("established peer at limit should cross threshold: score=%d want>=%d", score, cfg.RateScore)
	}

	// 4. A brand-new peer is admitted via eviction when table is full.
	newPeer := "198.51.100.99"
	score, _ = s.score(newPeer, "/", "", "", "browser")
	if score != 0 {
		t.Fatalf("new peer first request should not be rate-scored: score=%d", score)
	}
	if _, exists := s.rates.clients[newPeer]; !exists {
		t.Fatalf("new peer should be admitted to full table via eviction")
	}
	if len(s.rates.clients) != maxRateClients {
		t.Fatalf("table should stay at bound after eviction: got %d", len(s.rates.clients))
	}

	// 5. Other signals (path, UA) are still scored when table is full.
	score, reasons := s.score("198.51.100.98", "/.env", "/.env", "", "sqlmap")
	if score != 60 {
		t.Fatalf("sensitive path + missing UA should score 60 on full table: score=%d", score)
	}
	hasRate := false
	hasSensitive := false
	hasUA := false
	for _, r := range reasons {
		if r == "request_rate_threshold" {
			hasRate = true
		}
		if r == "sensitive_path_probe" {
			hasSensitive = true
		}
		if r == "automation_or_missing_user_agent" {
			hasUA = true
		}
	}
	if hasRate {
		t.Fatal("new peer on full table should not get rate threshold on first request")
	}
	if !hasSensitive || !hasUA {
		t.Fatalf("other signals lost on full table: reasons=%v", reasons)
	}
}
