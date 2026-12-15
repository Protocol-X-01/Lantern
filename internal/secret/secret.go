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
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return fmt.Errorf("%s must use only ASCII letters, digits, underscores, or hyphens", name)
		}
	}
	return nil
}
