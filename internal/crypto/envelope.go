// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"strconv"
)

// Envelope encryption for objects at rest (ADR 0133). Each object gets a
// random 256-bit data key that seals it in 64 KiB AES-256-GCM chunks; the
// data key is wrapped with a named key-encryption key. Chunk nonces bind the
// chunk's position and whether it is the last one, so truncation,
// reordering and extension fail authentication.
const (
	envelopeMagic  = "CRTENC01"
	envelopeChunk  = 64 << 10
	envelopeTag    = 16
	envelopePrefix = 7
)

// ErrEnvelope reports a malformed, tampered or undecryptable object.
var ErrEnvelope = errors.New("encrypted object failed authentication")

// MissingKeyError names the key that an object says it is sealed with and that the
// keyring lacks. Nothing is known about the object's bytes then; they are not damaged
// for that.
type MissingKeyError struct{ KeyID string }

func (e *MissingKeyError) Error() string {
	return "the object is sealed with the encryption key " + strconv.Quote(e.KeyID) + ", which is not configured"
}

// unreadable tells an object that ends too early from a source that failed: a
// connection that breaks says nothing about the object.
func unreadable(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrEnvelope
	}
	return err
}

var keyIDRule = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Keyring maps key IDs to 32-byte key-encryption keys; Current encrypts.
type Keyring struct {
	Current string
	Keys    map[string][]byte
}

// Valid reports whether the keyring can encrypt and every key is 256-bit.
func (k Keyring) Valid() bool {
	if _, ok := k.Keys[k.Current]; !ok {
		return false
	}
	for id, key := range k.Keys {
		if !keyIDRule.MatchString(id) || len(key) != 32 {
			return false
		}
	}
	return true
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EnvelopeSize is the encrypted size of a plaintext of n bytes under key ID.
func EnvelopeSize(n int64, keyID string) int64 {
	chunks := n / envelopeChunk
	if n%envelopeChunk != 0 || n == 0 {
		chunks++
	}
	return int64(len(envelopeMagic)+1+len(keyID)+12+32+envelopeTag+envelopePrefix) + n + chunks*envelopeTag
}

func chunkNonce(prefix []byte, counter uint32, last bool) []byte {
	nonce := make([]byte, 12)
	copy(nonce, prefix)
	binary.BigEndian.PutUint32(nonce[envelopePrefix:], counter)
	if last {
		nonce[11] = 1
	}
	return nonce
}

// Seal encrypts n bytes from src to dst under the keyring's current key.
func (k Keyring) Seal(dst io.Writer, src io.Reader, n int64) error {
	if !k.Valid() || n < 0 {
		return errors.New("invalid encryption keyring")
	}
	dek := make([]byte, 32)
	wrapNonce := make([]byte, 12)
	prefix := make([]byte, envelopePrefix)
	for _, b := range [][]byte{dek, wrapNonce, prefix} {
		if _, err := rand.Read(b); err != nil {
			return err
		}
	}
	defer clear(dek)
	kek, err := gcm(k.Keys[k.Current])
	if err != nil {
		return err
	}
	header := append([]byte(envelopeMagic), byte(len(k.Current)))
	header = append(header, k.Current...)
	header = append(header, wrapNonce...)
	// The header so far is authenticated with the wrapped key.
	header = kek.Seal(header, wrapNonce, dek, header)
	header = append(header, prefix...)
	if _, err := dst.Write(header); err != nil {
		return err
	}
	aead, err := gcm(dek)
	if err != nil {
		return err
	}
	buf := make([]byte, envelopeChunk)
	var counter uint32
	for remaining := n; ; counter++ {
		size := min(remaining, envelopeChunk)
		if _, err := io.ReadFull(src, buf[:size]); err != nil {
			return err
		}
		remaining -= size
		last := remaining == 0
		sealed := aead.Seal(nil, chunkNonce(prefix, counter, last), buf[:size], nil)
		if _, err := dst.Write(sealed); err != nil {
			return err
		}
		if last {
			return nil
		}
		if counter == 1<<32-1 {
			return errors.New("object too large to encrypt")
		}
	}
}

// Open decrypts an object written by Seal from src to dst, writing at most
// limit plaintext bytes, with any key in the keyring. ErrEnvelope means that the
// object is not what Seal wrote. A failing source returns its own error, and a key
// that is not there a MissingKeyError.
func (k Keyring) Open(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	var magic [len(envelopeMagic) + 1]byte
	if _, err := io.ReadFull(src, magic[:]); err != nil {
		return 0, unreadable(err)
	}
	if string(magic[:len(envelopeMagic)]) != envelopeMagic {
		return 0, ErrEnvelope
	}
	id := make([]byte, magic[len(envelopeMagic)])
	wrapNonce := make([]byte, 12)
	wrapped := make([]byte, 32+envelopeTag)
	prefix := make([]byte, envelopePrefix)
	for _, b := range [][]byte{id, wrapNonce, wrapped, prefix} {
		if _, err := io.ReadFull(src, b); err != nil {
			return 0, unreadable(err)
		}
	}
	if !keyIDRule.Match(id) {
		return 0, ErrEnvelope
	}
	key, ok := k.Keys[string(id)]
	if !ok {
		return 0, &MissingKeyError{KeyID: string(id)}
	}
	kek, err := gcm(key)
	if err != nil {
		return 0, ErrEnvelope
	}
	header := append(append(append([]byte{}, magic[:]...), id...), wrapNonce...)
	dek, err := kek.Open(nil, wrapNonce, wrapped, header)
	if err != nil {
		return 0, ErrEnvelope
	}
	defer clear(dek)
	aead, err := gcm(dek)
	if err != nil {
		return 0, ErrEnvelope
	}
	// Read one byte ahead to know whether a chunk is the last.
	buf := make([]byte, envelopeChunk+envelopeTag+1)
	have, err := io.ReadFull(src, buf)
	var written int64
	for counter := uint32(0); ; counter++ {
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return written, err
		}
		last := have <= envelopeChunk+envelopeTag
		size := min(have, envelopeChunk+envelopeTag)
		plain, openErr := aead.Open(nil, chunkNonce(prefix, counter, last), buf[:size], nil)
		if openErr != nil {
			return written, ErrEnvelope
		}
		if written+int64(len(plain)) > limit {
			return written, errors.New("decrypted object exceeds its limit")
		}
		if _, werr := dst.Write(plain); werr != nil {
			return written, werr
		}
		written += int64(len(plain))
		if last {
			return written, nil
		}
		// Carry the read-ahead byte into the next chunk.
		buf[0] = buf[envelopeChunk+envelopeTag]
		var more int
		more, err = io.ReadFull(src, buf[1:])
		have = 1 + more
	}
}
