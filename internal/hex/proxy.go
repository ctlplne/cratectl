// SPDX-License-Identifier: BUSL-1.1
package hex

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

const (
	// MaxKeyListBytes bounds a proxied keys/intermediate or keys/signing.
	MaxKeyListBytes = 64 << 10
	// MaxFreshnessBytes bounds a relayed x-hex-freshness header.
	MaxFreshnessBytes = 8 << 10
	// FreshnessHeader carries a repository's signed freshness for a
	// registry resource; clients from Hex 2.8 verify it with their key
	// lists.
	FreshnessHeader = "x-hex-freshness"
)

// ProxyKind classifies a proxy path as Kind does, and also "keys": the key
// lists (keys/intermediate and keys/signing) that Hex 2.8 and later read
// from a repository with root keys, such as repo.hex.pm.
func ProxyKind(p string) (kind, name, version string, ok bool) {
	if p == "keys/intermediate" || p == "keys/signing" {
		return "keys", "", "", true
	}
	return Kind(p)
}

// Registry reports whether kind is a signed registry resource.
func Registry(kind string) bool {
	return kind == "names" || kind == "versions" || kind == "package"
}

// Freshness checks the syntax of an x-hex-freshness header, as hex_core
// parses it, and returns the latest expiry its entries name. Clients verify
// the entries' signatures with their key lists; cratectl relays the header
// with the payload it was issued for.
func Freshness(header string) (int64, bool) {
	if header == "" || len(header) > MaxFreshnessBytes {
		return 0, false
	}
	entries := strings.Split(header, ",")
	if len(entries) > 16 {
		return 0, false
	}
	var latest int64
	for _, entry := range entries {
		parameters := map[string]string{}
		for _, part := range strings.Split(entry, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if _, seen := parameters[key]; !ok || seen {
				return 0, false
			}
			parameters[key] = value
		}
		expires, key, sig := parameters["expires"], parameters["key"], parameters["sig"]
		if expires == "" || len(expires) > 18 || strings.Trim(expires, "0123456789") != "" || len(key) == 0 || len(key) > 128 || len(sig) == 0 || len(sig) > 1024 {
			return 0, false
		}
		if _, err := hex.DecodeString(key); err != nil {
			return 0, false
		}
		if decoded, err := base64.StdEncoding.DecodeString(sig); err != nil || base64.StdEncoding.EncodeToString(decoded) != sig {
			return 0, false
		}
		n, err := strconv.ParseInt(expires, 10, 64)
		if err != nil {
			return 0, false
		}
		latest = max(latest, n)
	}
	return latest, true
}
