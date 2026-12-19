// Package secret contains small startup-only checks for deployment credentials.
package secret

import (
	"fmt"
	"strings"
)

const minimumLength = 32

// Require rejects absent, undersized, checked-in example placeholders, and
// characters unsafe for an HTTP header or NGINX template without including the
// secret value in an error message.
func Require(name, value string) error {
	if len(value) < minimumLength {
		return fmt.Errorf("%s must contain at least %d characters", name, minimumLength)
	}
	if strings.HasPrefix(value, "replace-with-") {
		return fmt.Errorf("%s must not use an example placeholder", name)
	}
	if !hasSufficientEntropy(value) {
		return fmt.Errorf("%s must not use a low-entropy value (too many repeated characters)", name)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return fmt.Errorf("%s must use only ASCII letters, digits, underscores, or hyphens", name)
		}
	}
	return nil
}

// hasSufficientEntropy rejects trivially guessable secrets such as a single
// repeated character or a short repeating pattern. It does not measure true
// entropy; it only catches the most obvious low-entropy choices.
func hasSufficientEntropy(value string) bool {
	if len(value) < 4 {
		return false
	}
	// Reject if more than half the characters are the same.
	freq := make(map[byte]int)
	for i := 0; i < len(value); i++ {
		freq[value[i]]++
	}
	maxFreq := 0
	for _, f := range freq {
		if f > maxFreq {
			maxFreq = f
		}
	}
	if maxFreq > len(value)/2 {
		return false
	}
	// Reject short repeating patterns (e.g., "abababab...").
	for patLen := 1; patLen <= len(value)/2; patLen++ {
		pattern := value[:patLen]
		repeated := true
		for i := patLen; i < len(value); i += patLen {
			end := i + patLen
			if end > len(value) {
				end = len(value)
			}
			if value[i:end] != pattern[:end-i] {
				repeated = false
				break
			}
		}
		if repeated {
			return false
		}
	}
	return true
}
