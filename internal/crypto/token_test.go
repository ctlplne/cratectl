// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Tokens keep their format, 32 random bytes in unpadded base64url, and never
// start with "-": a client that takes a token as a separate command-line
// argument would read it as an option (mix hex.repo add's --auth-key did).
// Without the redraw about one token in 64 starts with "-", so ten thousand
// draws would all miss it with probability below 1e-67.
func TestTokensNeverStartWithADash(t *testing.T) {
	seen := map[string]bool{}
	for n := 0; n < 10000; n++ {
		token, err := Token()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(raw) != 32 || len(token) != 43 {
			t.Fatal("token format", token, err)
		}
		if strings.HasPrefix(token, "-") {
			t.Fatal("token starts with a dash", token)
		}
		if seen[token] {
			t.Fatal("repeated token", token)
		}
		seen[token] = true
	}
}
