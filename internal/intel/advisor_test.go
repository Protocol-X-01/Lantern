package intel

import (
	"context"
	"testing"
	"time"
)

type testAdvisor struct{ provider string }

func (a testAdvisor) Analyze(context.Context, Observation) (Advisory, error) {
	return Advisory{Provider: a.provider, Summary: "advisory only", At: time.Now()}, nil
}

func TestFanOutReturnsConcurrentAdvisories(t *testing.T) {
	results, err := FanOut(context.Background(), Observation{Score: 60}, testAdvisor{"one"}, testAdvisor{"two"})
	if err != nil {
		t.Fatal(err)
	}
	providers := map[string]bool{}
	for result := range results {
		if result.Err != nil {
			t.Fatal(result.Err)
		}
		providers[result.Advisory.Provider] = true
	}
	if len(providers) != 2 {
		t.Fatalf("got %d provider results", len(providers))
	}
}

func TestFanOutBoundsAndRejectsNilAdvisors(t *testing.T) {
	tooMany := make([]Advisor, 6)
	for i := range tooMany {
		tooMany[i] = testAdvisor{provider: "test"}
	}
	if _, err := FanOut(context.Background(), Observation{}, tooMany...); err == nil {
		t.Fatal("expected advisor limit")
	}
	if _, err := FanOut(context.Background(), Observation{}, nil); err == nil {
		t.Fatal("expected nil advisor rejection")
	}
}
