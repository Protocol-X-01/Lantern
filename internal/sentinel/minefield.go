package sentinel

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

const maxMines = 32
const maxMineCandidates = 8

// parseMines reads a deployment list of SHA-256 hex digests. The planted
// values themselves stay out of the config and out of the audit log.
func parseMines(value string) ([][32]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	if len(parts) > maxMines {
		return nil, fmt.Errorf("LANTERN_MINEFIELD_SHA256 accepts at most %d hashes", maxMines)
	}
	mines := make([][32]byte, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(strings.ToLower(part))
		raw, err := hex.DecodeString(part)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("LANTERN_MINEFIELD_SHA256 entries must be hex SHA-256 digests")
		}
		var mine [32]byte
		copy(mine[:], raw)
		mines = append(mines, mine)
	}
	return mines, nil
}

var mineQueryKeys = []string{"access_key", "api_key", "token", "key", "secret", "password"}

func mineCandidates(presented, apiKey, rawQuery string) []string {
	out := make([]string, 0, maxMineCandidates)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 8 || len(v) > 4096 || len(out) >= maxMineCandidates {
			return
		}
		out = append(out, v)
	}
	add(presented)
	if rest, ok := strings.CutPrefix(strings.TrimSpace(presented), "Bearer "); ok {
		add(rest)
	}
	add(apiKey)
	if rawQuery == "" || len(out) >= maxMineCandidates {
		return out
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return out
	}
	for _, name := range mineQueryKeys {
		for _, v := range q[name] {
			add(v)
		}
	}
	return out
}

func mineHit(mines [][32]byte, candidates []string) bool {
	if len(mines) == 0 || len(candidates) == 0 {
		return false
	}
	hit := 0
	for _, candidate := range candidates {
		sum := sha256.Sum256([]byte(candidate))
		for i := range mines {
			hit |= subtle.ConstantTimeCompare(sum[:], mines[i][:])
		}
	}
	return hit == 1
}
