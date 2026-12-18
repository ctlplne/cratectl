// SPDX-License-Identifier: BUSL-1.1
// Package crypto is the sole boundary for cryptographic primitives.
package crypto

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1" // npm's legacy shasum is a compatibility checksum, never an authority.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"hash/crc32"
)

func SHA256() hash.Hash { return sha256.New() }

type TokenDigest [sha256.Size]byte

func DigestToken(token []byte) TokenDigest { return sha256.Sum256(token) }

func (d TokenDigest) Matches(token string) bool {
	supplied := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(d[:], supplied[:]) == 1
}

// ZIPCRC32 is a ZIP compatibility checksum, never a content authority.
func ZIPCRC32() hash.Hash32  { return crc32.NewIEEE() }
func Digest(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func SHA1(b []byte) string   { v := sha1.Sum(b); return hex.EncodeToString(v[:]) }
func Integrity(b []byte) string {
	v := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(v[:])
}
func Token() (string, error) {
	b := make([]byte, 32)
	defer clear(b)
	// A token never starts with "-", so command-line clients that take it
	// as a separate argument cannot read it as an option. The first
	// character encodes the first byte's top six bits, and 62 is "-"; a draw
	// that would start with it is drawn again, which costs under 0.03 bits.
	for {
		if _, e := rand.Read(b); e != nil {
			return "", e
		}
		if b[0]>>2 != 62 {
			return base64.RawURLEncoding.EncodeToString(b), nil
		}
	}
}

// CompatibilityHash supports the checksums ordinary Maven clients request.
// SHA-1 and MD5 here do not authorize content; SHA-256 remains the blob identity.
func CompatibilityHash(algorithm string) hash.Hash {
	switch algorithm {
	case "sha1":
		return sha1.New()
	case "sha256":
		return sha256.New()
	case "sha512":
		return sha512.New()
	case "sha384":
		return sha512.New384()
	case "md5":
		return md5.New()
	}
	return nil
}

// RandomHex returns n random bytes in lowercase hexadecimal, for identifiers
// such as W3C trace and span IDs. It never returns all zeros, which those
// formats reserve.
func RandomHex(n int) (string, error) {
	if n < 1 || n > 64 {
		return "", errors.New("random identifier length must be 1–64 bytes")
	}
	b := make([]byte, n)
	for {
		if _, e := rand.Read(b); e != nil {
			return "", e
		}
		for _, v := range b {
			if v != 0 {
				return hex.EncodeToString(b), nil
			}
		}
	}
}
