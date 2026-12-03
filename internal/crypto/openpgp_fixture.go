//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"math/bits"
	"strings"
	"time"
)

// OpenPGPFixture is a publisher key for integration tests only: it exists so
// stock clients can be shown publisher-signed packages. Production builds
// carry no OpenPGP signing; cratectl only verifies publisher signatures.
type OpenPGPFixture struct {
	ed      ed25519.PrivateKey
	rsa     *rsa.PrivateKey
	body    []byte
	fpr     []byte
	key     []byte
	armored []byte
	subkey  *OpenPGPFixture
}

// NewOpenPGPEd25519Fixture derives a deterministic EdDSA (legacy Ed25519)
// certificate from seed.
func NewOpenPGPEd25519Fixture(seed []byte, created time.Time, userID string) (*OpenPGPFixture, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, ErrOpenPGP
	}
	f := &OpenPGPFixture{ed: ed25519.NewKeyFromSeed(seed)}
	material := append([]byte{byte(len(pgpEd25519OID))}, pgpEd25519OID...)
	material = append(material, fixtureMPI(append([]byte{0x40}, f.ed.Public().(ed25519.PublicKey)...))...)
	return f, f.certify(created, pgpEdDSALegacy, material, userID)
}

// GenerateOpenPGPRSAFixture creates a fresh RSA certificate.
func GenerateOpenPGPRSAFixture(bits int, created time.Time, userID string) (*OpenPGPFixture, error) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	return NewOpenPGPRSAFixture(key, created, userID)
}

// NewOpenPGPRSAFixture wraps an RSA key in a certificate.
func NewOpenPGPRSAFixture(key *rsa.PrivateKey, created time.Time, userID string) (*OpenPGPFixture, error) {
	f := &OpenPGPFixture{rsa: key}
	material := append(fixtureMPI(key.N.Bytes()), fixtureMPI(big.NewInt(int64(key.E)).Bytes())...)
	return f, f.certify(created, pgpRSA, material, userID)
}

func (f *OpenPGPFixture) PublicKey() []byte { return bytes.Clone(f.armored) }
func (f *OpenPGPFixture) KeyID() string     { return strings.ToUpper(hex.EncodeToString(f.fpr[12:])) }

// DetachSign returns a binary detached signature over message.
func (f *OpenPGPFixture) DetachSign(message []byte, at time.Time) ([]byte, error) {
	if f.subkey != nil {
		return f.subkey.sign(pgpBinaryDoc, message, f.subkey.subpackets(at, false))
	}
	return f.sign(pgpBinaryDoc, message, f.subpackets(at, false))
}

// ArmoredSignature wraps a binary signature in ASCII armor.
func ArmoredSignature(signature []byte) []byte { return fixtureArmor("PGP SIGNATURE", signature) }

func (f *OpenPGPFixture) certify(created time.Time, algorithm byte, material []byte, userID string) error {
	f.body = append([]byte{4, 0, 0, 0, 0, algorithm}, material...)
	binary.BigEndian.PutUint32(f.body[1:5], uint32(created.Unix()))
	sum := sha1.Sum(openPGPKeyHashPrefix(f.body))
	f.fpr = sum[:]
	uid := []byte(userID)
	data := append(openPGPKeyHashPrefix(f.body), 0xb4, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(data[len(data)-4:], uint32(len(uid)))
	certification, err := f.sign(0x13, append(data, uid...), f.subpackets(created, true))
	if err != nil {
		return err
	}
	var key bytes.Buffer
	key.Write(fixturePacket(pgpTagPublicKey, f.body))
	key.Write(fixturePacket(pgpTagUserID, uid))
	key.Write(certification)
	f.key = key.Bytes()
	f.armored = fixtureArmor("PGP PUBLIC KEY BLOCK", f.key)
	return nil
}

// AddSigningSubkey binds a deterministic Ed25519 signing subkey, with its
// primary-key back-signature, and makes DetachSign use it.
func (f *OpenPGPFixture) AddSigningSubkey(seed []byte, created time.Time) error {
	if len(seed) != ed25519.SeedSize {
		return ErrOpenPGP
	}
	sub := &OpenPGPFixture{ed: ed25519.NewKeyFromSeed(seed)}
	material := append([]byte{byte(len(pgpEd25519OID))}, pgpEd25519OID...)
	material = append(material, fixtureMPI(append([]byte{0x40}, sub.ed.Public().(ed25519.PublicKey)...))...)
	sub.body = append([]byte{4, 0, 0, 0, 0, pgpEdDSALegacy}, material...)
	binary.BigEndian.PutUint32(sub.body[1:5], uint32(created.Unix()))
	sum := sha1.Sum(openPGPKeyHashPrefix(sub.body))
	sub.fpr = sum[:]
	data := append(openPGPKeyHashPrefix(f.body), openPGPKeyHashPrefix(sub.body)...)
	back, err := sub.sign(0x19, data, sub.subpackets(created, false))
	if err != nil {
		return err
	}
	backBody := back[2:]
	if back[1] >= 192 {
		backBody = back[3:]
	}
	hashed := append(f.subpackets(created, false), 2, 27, 0x02)
	hashed = append(hashed, byte(len(backBody)+1), 32)
	hashed = append(hashed, backBody...)
	binding, err := f.sign(pgpSubkeyBind, data, hashed)
	if err != nil {
		return err
	}
	f.key = append(append(f.key, fixturePacket(pgpTagSubkey, sub.body)...), binding...)
	f.armored = fixtureArmor("PGP PUBLIC KEY BLOCK", f.key)
	f.subkey = sub
	return nil
}

func (f *OpenPGPFixture) subpackets(at time.Time, certification bool) []byte {
	created := []byte{5, 2, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(created[2:], uint32(at.Unix()))
	out := append(created, append([]byte{22, 33, 4}, f.fpr...)...)
	if certification {
		out = append(out, 2, 27, 0x03, 2, 21, 8)
	}
	return out
}

func (f *OpenPGPFixture) sign(kind byte, data, hashedSubpackets []byte) ([]byte, error) {
	algorithm := byte(pgpRSA)
	if f.ed != nil {
		algorithm = pgpEdDSALegacy
	}
	hashed := append([]byte{4, kind, algorithm, 8, byte(len(hashedSubpackets) >> 8), byte(len(hashedSubpackets))}, hashedSubpackets...)
	h := sha256.New()
	h.Write(data)
	h.Write(hashed)
	trailer := []byte{4, 0xff, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(trailer[2:], uint32(len(hashed)))
	h.Write(trailer)
	digest := h.Sum(nil)
	body := append(bytes.Clone(hashed), 0, 10, 9, 16)
	body = append(body, f.fpr[12:]...)
	body = append(body, digest[:2]...)
	if f.ed != nil {
		signature := ed25519.Sign(f.ed, digest)
		body = append(body, fixtureMPI(signature[:32])...)
		body = append(body, fixtureMPI(signature[32:])...)
	} else {
		signature, err := rsa.SignPKCS1v15(nil, f.rsa, crypto.SHA256, digest)
		if err != nil {
			return nil, err
		}
		body = append(body, fixtureMPI(signature)...)
	}
	return fixturePacket(pgpTagSignature, body), nil
}

func fixtureMPI(value []byte) []byte {
	value = bytes.TrimLeft(value, "\x00")
	if len(value) == 0 {
		return []byte{0, 0}
	}
	count := (len(value)-1)*8 + bits.Len8(value[0])
	return append([]byte{byte(count >> 8), byte(count)}, value...)
}

func fixturePacket(tag byte, body []byte) []byte {
	header := []byte{0xc0 | tag}
	switch n := len(body); {
	case n < 192:
		header = append(header, byte(n))
	case n < 8384:
		header = append(header, byte((n-192)>>8+192), byte(n-192))
	default:
		header = append(header, 0xff, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(header, body...)
}

func fixtureArmor(kind string, data []byte) []byte {
	encoded := base64.StdEncoding.EncodeToString(data)
	var out strings.Builder
	out.WriteString("-----BEGIN " + kind + "-----\n\n")
	for len(encoded) > 64 {
		out.WriteString(encoded[:64] + "\n")
		encoded = encoded[64:]
	}
	crc := openPGPCRC24(data)
	out.WriteString(encoded + "\n=" + base64.StdEncoding.EncodeToString([]byte{byte(crc >> 16), byte(crc >> 8), byte(crc)}) + "\n-----END " + kind + "-----\n")
	return []byte(out.String())
}
