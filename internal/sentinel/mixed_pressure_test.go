package sentinel

import (
	"container/list"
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
		_, _ = s.score(peer, "/", "", "", "browser", 0)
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
		s.score(peer, "/", "", "", "browser", 0)
	}
	score, _ := s.score(peer, "/", "", "", "browser", 0)
	if score < cfg.RateScore {
		t.Fatalf("established peer at limit should cross threshold: score=%d want>=%d", score, cfg.RateScore)
	}

	// 4. A brand-new peer is admitted via eviction when table is full.
	newPeer := "198.51.100.99"
	score, _ = s.score(newPeer, "/", "", "", "browser", 0)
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
	score, reasons := s.score("198.51.100.98", "/.env", "/.env", "", "sqlmap", 0)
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

func TestEvictedPeerRestoresCountOnReturn(t *testing.T) {
	cfg := Config{
		Threshold: 60, Shadow: true, Limit: 2, RateScore: 25, Window: time.Minute,
		Key: []byte("secure-hmac-key-0123456789abcdef0123456789"), GatewayToken: testGatewayToken,
	}
	s := newSentinel(cfg, nil)
	start := time.Unix(0, 0)
	s.now = func() time.Time { return start }

	established := "198.51.100.1"
	// Bring established peer to its rate limit.
	for range cfg.Limit {
		_, _ = s.score(established, "/", "", "", "browser", 0)
	}
	score, _ := s.score(established, "/", "", "", "browser", 0)
	if score < cfg.RateScore {
		t.Fatalf("established peer at limit should cross threshold: score=%d want>=%d", score, cfg.RateScore)
	}

	// Flood the table with fresh peers to evict the established peer.
	// 8192 fills the table; a few more trigger eviction. Ban list holds 4096,
	// so this small flood keeps the established peer's ban entry intact.
	const churn = 8292
	for i := 0; i < churn; i++ {
		peer := fmt.Sprintf("2001:db8::%x", i)
		_, _ = s.score(peer, "/", "", "", "browser", 0)
	}
	if _, exists := s.rates.clients[established]; exists {
		t.Fatal("established peer should have been evicted from full table")
	}

	// Established peer returns: ban list should restore its count,
	// so it's immediately rate-scored (not starting from 0).
	score, _ = s.score(established, "/", "", "", "browser", 0)
	if score < cfg.RateScore {
		t.Fatalf("evicted peer returning should be rate-scored: score=%d want>=%d", score, cfg.RateScore)
	}
	if _, exists := s.rates.clients[established]; !exists {
		t.Fatal("evicted peer should be back in rate table after return")
	}
}

func TestRestoredBanEntryExpiresAndIsReclaimable(t *testing.T) {
	rt := rateTable{clients: make(map[string]*list.Element)}
	now := time.Unix(0, 0)
	window := time.Minute
	for i := 0; i < maxRateClients; i++ {
		rt.observe(fmt.Sprintf("10.0.%d.%d", i/256, i%256), now, window, 2)
	}
	victim := "10.0.0.0"
	rt.observe("10.99.0.1", now, window, 2)
	if _, ok := rt.banList[victim]; !ok {
		t.Fatal("oldest peer should have been evicted to the ban list")
	}

	// Returning peer must be linked into the expiry list, not left dangling
	// outside it where it could never expire or be reclaimed.
	rt.observe(victim, now, window, 2)
	if rt.expiry.Len() != len(rt.clients) {
		t.Fatalf("restored entry must be linked into expiry list: expiry=%d clients=%d", rt.expiry.Len(), len(rt.clients))
	}
	later := now.Add(window + time.Second)
	for rt.reclaim(later) > 0 {
	}
	if _, ok := rt.clients[victim]; ok {
		t.Fatal("restored ban entry must expire and be reclaimable after its window")
	}
	if rt.expiry.Len() != len(rt.clients) {
		t.Fatalf("expiry list and client map diverged after reclaim: expiry=%d clients=%d", rt.expiry.Len(), len(rt.clients))
	}
}

func TestBanReturnKeepsTableBounded(t *testing.T) {
	rt := rateTable{clients: make(map[string]*list.Element)}
	now := time.Unix(0, 0)
	window := time.Minute
	for i := 0; i < maxRateClients; i++ {
		rt.observe(fmt.Sprintf("10.1.%d.%d", i/256, i%256), now, window, 2)
	}
	for i := 0; i < 8; i++ {
		rt.observe(fmt.Sprintf("10.99.0.%d", i), now, window, 2)
	}
	for i := 0; i < 8; i++ {
		peer := fmt.Sprintf("10.1.0.%d", i)
		if _, ok := rt.banList[peer]; !ok {
			t.Fatalf("peer %s should be in the ban list before return", peer)
		}
		rt.observe(peer, now, window, 2)
		if len(rt.clients) > maxRateClients {
			t.Fatalf("ban return grew table past bound: %d > %d", len(rt.clients), maxRateClients)
		}
	}
	if rt.expiry.Len() != len(rt.clients) {
		t.Fatalf("expiry list and client map diverged: expiry=%d clients=%d", rt.expiry.Len(), len(rt.clients))
	}
}

func TestBanListFloodDoesNotEvictHighCountOffender(t *testing.T) {
	cfg := Config{
		Threshold: 60, Shadow: true, Limit: 5, RateScore: 25, Window: time.Minute,
		Key: []byte("secure-hmac-key-0123456789abcdef0123456789"), GatewayToken: testGatewayToken,
	}
	s := newSentinel(cfg, nil)
	start := time.Unix(0, 0)
	s.now = func() time.Time { return start }

	offender := "198.51.100.99"
	for range cfg.Limit + 1 {
		_, _ = s.score(offender, "/", "", "", "browser", 0)
	}

	// Churn through table + full ban-list capacity with single-request peers (count=1).
	// Count-aware ban-list eviction must preserve the high-count offender.
	const churn = maxRateClients + maxBanListClients + 200
	for i := 0; i < churn; i++ {
		peer := fmt.Sprintf("2001:db8:1::%x", i)
		_, _ = s.score(peer, "/", "", "", "browser", 0)
	}

	score, reasons := s.score(offender, "/", "", "", "browser", 0)
	if score < cfg.RateScore {
		t.Fatalf("offender should retain rate penalty after low-count flood: score=%d reasons=%v", score, reasons)
	}
}
