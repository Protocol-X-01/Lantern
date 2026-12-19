// Package secret contains small startup-only checks for deployment credentials
// and symmetric encryption helpers for secrets stored at rest.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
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

// Encrypt encrypts plaintext using AES-GCM with a 32-byte key. The result is
// base64-encoded with an "enc:" prefix so callers can detect encrypted values
// at rest. A fresh random nonce is used for every call, so the same plaintext
// encrypts to different ciphertext each time.
func Encrypt(key []byte, plaintext string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("encryption key must be exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decrypts a value produced by Encrypt. Values without the "enc:"
// prefix are returned as-is, providing a plaintext fallback for migration.
func Decrypt(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:") {
		return value, nil
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:"))
	if err != nil {
		return "", errors.New("invalid encrypted value")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < gcm.NonceSize() {
		return "", errors.New("encrypted value too short")
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("decryption failed")
	}
	return string(plaintext), nil
}
