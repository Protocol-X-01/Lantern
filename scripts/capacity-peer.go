// capacity-peer sends bounded synthetic page reads from a disposable candidate network.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

type observation struct {
	RequestID string  `json:"request_id"`
	Source    string  `json:"source"`
	StartNS   int64   `json:"start_unix_ns"`
	LatencyMS float64 `json:"latency_ms"`
	Status    int     `json:"status"`
}

func main() {
	if len(os.Args) != 4 || (os.Args[2] != "a" && os.Args[2] != "b") {
		log.Fatal("usage: capacity-peer {below|over|recovery} {a|b} <start UNIX milliseconds>")
	}
	rate := 3
	switch os.Args[1] {
	case "below", "recovery":
	case "over":
		if os.Args[2] == "a" {
			rate = 11
		} else {
			rate = 13
		}
	default:
		log.Fatal("unknown candidate calibration phase")
	}
	milliseconds, err := strconv.ParseInt(os.Args[3], 10, 64)
	if err != nil {
		log.Fatal("invalid candidate phase start")
	}
	start := time.UnixMilli(milliseconds)
	if pause := time.Until(start); pause < 0 || pause > 5*time.Second {
		log.Fatal("candidate phase start must be within the next five seconds")
	} else {
		time.Sleep(pause)
	}

	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	log.SetFlags(0)
	encoder := json.NewEncoder(os.Stdout)
	interval := time.Second / time.Duration(rate)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for i := 0; i < 8*rate; i++ {
		release := time.Now().Add(interval)
		sample, err := observe(ctx, client)
		if err != nil {
			log.Fatal(err)
		}
		if err := encoder.Encode(sample); err != nil {
			log.Fatal(err)
		}
		// Late responses move the schedule forward rather than causing bursts.
		time.Sleep(time.Until(release))
	}
}

func observe(ctx context.Context, client *http.Client) (observation, error) {
	var sample observation
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://edge:8080/journey", nil)
	if err != nil {
		return sample, err
	}
	req.Host = "localhost"
	req.Header.Set("User-Agent", "MIRAGE-benign-journey")
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if address, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok {
			sample.Source = address.IP.String()
		}
	}}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return sample, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil {
		return sample, err
	}
	sample.StartNS = start.UnixNano()
	sample.LatencyMS = float64(time.Since(start).Microseconds()) / 1e3
	sample.RequestID = res.Header.Get("X-Mirage-Request-ID")
	sample.Status = res.StatusCode
	if sample.Source == "" || !requestIDPattern.MatchString(sample.RequestID) {
		return sample, fmt.Errorf("missing source or request correlation")
	}
	switch sample.Status {
	case http.StatusOK:
		if !strings.Contains(string(body), "Submit synthetic request") {
			return sample, fmt.Errorf("synthetic landing content is missing")
		}
	case http.StatusTooManyRequests:
		if res.Header.Get("X-Mirage-Edge-Limit") != "rate" {
			return sample, fmt.Errorf("request-rate disposition is missing")
		}
	default:
		return sample, fmt.Errorf("unexpected synthetic landing status: %d", sample.Status)
	}
	return sample, nil
}
