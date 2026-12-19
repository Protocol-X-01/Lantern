package secret

import (
	"testing"
)

func TestRequireRejectsUnsafeExampleValues(t *testing.T) {
	for _, value := range []string{"", "short", "replace-with-at-least-32-random-characters"} {
		if err := Require("MIRAGE_TEST_SECRET", value); err == nil {
			t.Fatalf("Require(%q) unexpectedly accepted an unsafe value", value)
		}
	}
	if err := Require("MIRAGE_TEST_SECRET", "secure-token-0123456789abcdef0123456789"); err != nil {
		t.Fatalf("Require() rejected a valid test secret: %v", err)
	}
}

func TestRequireRejectsCharactersUnsafeForHeadersAndTemplates(t *testing.T) {
	for _, value := range []string{
		"valid-secret-0123456789abcdef0123456789+",
		"valid-secret-0123456789abcdef0123456789/",
		"valid-secret-0123456789abcdef0123456789 ",
		"valid-secret-0123456789abcdef0123456789\n",
	} {
		if err := Require("MIRAGE_TEST_SECRET", value); err == nil {
			t.Fatalf("Require(%q) unexpectedly accepted an unsafe header/template value", value)
		}
	}
	if err := Require("MIRAGE_TEST_SECRET", "safe_token-0123456789abcdef0123456789"); err != nil {
		t.Fatalf("Require() rejected a header/template-safe value: %v", err)
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	plaintext := "gateway-token-abc123-def456-ghi789"

	encrypted, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if encrypted == plaintext {
		t.Fatal("Encrypt() returned plaintext unchanged")
	}
	if !hasEncPrefix(encrypted) {
		t.Fatal("encrypted value missing enc: prefix")
	}

	decrypted, err := Decrypt(key, encrypted)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}
	if decrypted != plaintext {
		t.Fatalf("Decrypt() returned %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptUsesRandomNonce(t *testing.T) {
	key := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	plaintext := "same-plaintext-every-time"

	a, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	b, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if a == b {
		t.Fatal("Encrypt() produced identical ciphertext for same plaintext — nonce may not be random")
	}
}

func TestDecryptRejectsTamperedCiphertext(t *testing.T) {
	key := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	encrypted, err := Encrypt(key, "some-plaintext")
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	// Flip a byte in the ciphertext (after the enc: prefix and base64 decode).
	tampered := "enc:" + flipBase64Byte(encrypted[4:])
	if _, err := Decrypt(key, tampered); err == nil {
		t.Fatal("Decrypt() accepted tampered ciphertext")
	}
}

func TestDecryptReturnsPlaintextForNonEncryptedValue(t *testing.T) {
	key := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	plaintext := "plain-text-value"
	decrypted, err := Decrypt(key, plaintext)
	if err != nil {
		t.Fatalf("Decrypt() failed on non-encrypted value: %v", err)
	}
	if decrypted != plaintext {
		t.Fatalf("Decrypt() returned %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptRejectsWrongKeySize(t *testing.T) {
	if _, err := Encrypt([]byte("too-short"), "plaintext"); err == nil {
		t.Fatal("Encrypt() accepted a key shorter than 32 bytes")
	}
	if _, err := Encrypt(make([]byte, 16), "plaintext"); err == nil {
		t.Fatal("Encrypt() accepted a 16-byte key")
	}
	if _, err := Encrypt(make([]byte, 64), "plaintext"); err == nil {
		t.Fatal("Encrypt() accepted a 64-byte key")
	}
}

func hasEncPrefix(value string) bool {
	return len(value) >= 4 && value[:4] == "enc:"
}

// flipBase64Byte flips one bit in a base64-encoded string to corrupt it.
func flipBase64Byte(b64 string) string {
	if len(b64) == 0 {
		return b64
	}
	runes := []rune(b64)
	runes[0] ^= 0x01
	return string(runes)
}
