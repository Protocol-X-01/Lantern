// Package intel defines an advisory-only extension point. This package is
// intentionally not imported by Sentinel or the request routing path.
package intel

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Observation contains minimized evidence suitable for asynchronous review.
// It deliberately has no raw client address or policy mutation capability.
type Observation struct {
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
	Path    string   `json:"path"`
}

type Advisory struct {
	Provider string    `json:"provider"`
	Summary  string    `json:"summary"`
	Tags     []string  `json:"tags,omitempty"`
	At       time.Time `json:"at"`
}

// Advisor adapters may call remote models, but their return value is advisory
// data only. Sentinel owns scoring, thresholds and all enforcement decisions.
type Advisor interface {
	Analyze(context.Context, Observation) (Advisory, error)
}

type Result struct {
	Advisory Advisory
	Err      error
}

// FanOut starts one asynchronous call per advisor and returns a buffered result
// channel. Results cannot affect Sentinel policy. The five-advisor limit bounds
// concurrency; providers should also honor context cancellation and set their
// own network timeouts.
func FanOut(ctx context.Context, observation Observation, advisors ...Advisor) (<-chan Result, error) {
	if len(advisors) > 5 {
		return nil, fmt.Errorf("at most five advisory models are supported")
	}
	for _, advisor := range advisors {
		if advisor == nil {
			return nil, fmt.Errorf("advisor cannot be nil")
		}
	}
	results := make(chan Result, len(advisors))
	var wg sync.WaitGroup
	for _, advisor := range advisors {
		wg.Add(1)
		go func(a Advisor) {
			defer wg.Done()
			advisory, err := a.Analyze(ctx, observation)
			select {
			case results <- Result{Advisory: advisory, Err: err}:
			case <-ctx.Done():
			}
		}(advisor)
	}
	go func() { wg.Wait(); close(results) }()
	return results, nil
}
