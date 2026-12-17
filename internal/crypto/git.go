// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/sha1"
	"encoding/hex"
	"hash"
	"strconv"
)

// GitObjectID is a git object's SHA-1 name: the hash of "KIND SIZE\0" and
// the content (ADR 0151). Git's object model fixes the algorithm; it names
// content and is not relied on for integrity, which SHA-256 provides.
func GitObjectID(kind string, content []byte) string {
	h := sha1.New()
	h.Write([]byte(kind + " " + strconv.Itoa(len(content)) + "\x00"))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// GitHash is a streaming SHA-1, the checksum git's pack format carries.
type GitHash struct{ h hash.Hash }

// NewGitHash starts a pack checksum.
func NewGitHash() *GitHash { return &GitHash{h: sha1.New()} }

func (g *GitHash) Write(p []byte) (int, error) { return g.h.Write(p) }

// Sum returns the checksum of everything written.
func (g *GitHash) Sum() []byte { return g.h.Sum(nil) }
