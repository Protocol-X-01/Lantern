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
