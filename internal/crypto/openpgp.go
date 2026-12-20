// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"     // OpenPGP v4 fingerprints are defined over SHA-1; they identify keys, never content.
	_ "crypto/sha256" // registers SHA-224 and SHA-256 for signature digests
	_ "crypto/sha512" // registers SHA-384 and SHA-512 for signature digests
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math/big"
	"strings"
)

// ErrOpenPGP reports a publisher key or detached signature that is malformed,
// unsupported or does not verify.
var ErrOpenPGP = errors.New("invalid OpenPGP publisher key or signature")

const (
	MaxOpenPGPKeyBytes       = 64 << 10
	MaxOpenPGPSignatureBytes = 16 << 10
	openPGPPacketLimit       = 256
)

const (
	pgpRSA          = 1
	pgpRSASignOnly  = 3
	pgpEdDSALegacy  = 22
	pgpEd25519      = 27
	pgpBinaryDoc    = 0x00
	pgpSubkeyBind   = 0x18
	pgpTagSignature = 2
	pgpTagPublicKey = 6
	pgpTagUserID    = 13
	pgpTagSubkey    = 14
)

var pgpEd25519OID = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}

type pgpPacket struct {
	tag  byte
	body []byte
}

type pgpKey struct {
	body []byte
	id   []byte
	rsa  *rsa.PublicKey
	ed   ed25519.PublicKey
}

type pgpSignature struct {
	kind, algorithm byte
	hash            crypto.Hash
	hashed          []byte
	left16          []byte
	issuer          []byte
	issuerFPR       []byte
	flags           byte
	hasFlags        bool
	rsaSig          []byte
	edSig           []byte
}

// VerifyOpenPGPDetached checks a binary-document detached signature over
// message against an ASCII-armored public key. The signer is the primary key
// or a signing subkey bound to it. It returns the primary key ID in uppercase
// hexadecimal. Only RSA and Ed25519 keys with SHA-2 digests are accepted. This
// is a publication consistency check: clients verify again with the key the
// registry serves, including identities, expiry and revocation.
func VerifyOpenPGPDetached(armoredKey, signature, message []byte) (string, error) {
	sig, err := parseDetachedSignature(signature)
	if err != nil {
		return "", err
	}
	h := sig.hash.New()
	h.Write(message)
	return verifyDetachedDigest(armoredKey, sig, sig.digest(h))
}

// VerifyOpenPGPDetachedReader checks a binary-document detached signature
// over the bytes message yields against any of several ASCII-armored public
// keys, reading message once. It returns the verifying primary key ID, as
// VerifyOpenPGPDetached does.
func VerifyOpenPGPDetachedReader(armoredKeys [][]byte, signature []byte, message io.Reader) (string, error) {
	sig, err := parseDetachedSignature(signature)
	if err != nil {
		return "", err
	}
	h := sig.hash.New()
	if _, err := io.Copy(h, message); err != nil {
		return "", err
	}
	digest := sig.digest(h)
	for _, key := range armoredKeys {
		if id, err := verifyDetachedDigest(key, sig, digest); err == nil {
			return id, nil
		}
	}
	return "", ErrOpenPGP
}

// OpenPGPDetachedSignatureCovers checks, without a key, that a
// binary-document detached signature, armored or not, was made over the
// bytes message yields: the two digest octets the signature carries must
// match the digest of message and the signature's hashed trailer. This binds
// a signature to a file, not to a signer: a signature over other bytes
// passes with probability 2^-16, and whether it verifies is for the
// consuming client to decide with its own keyring. The signature must be one
// that VerifyOpenPGPDetached could check: an RSA or Ed25519 signature with a
// SHA-2 digest. It returns the key ID the signature names, from its issuer
// fingerprint or issuer subpacket, in uppercase hexadecimal, or "" when it
// names none.
func OpenPGPDetachedSignatureCovers(signature []byte, message io.Reader) (string, error) {
	sig, err := parseDetachedSignature(signature)
	if err != nil {
		return "", err
	}
	h := sig.hash.New()
	if _, err := io.Copy(h, message); err != nil {
		return "", err
	}
	if !bytes.Equal(sig.digest(h)[:2], sig.left16) {
		return "", ErrOpenPGP
	}
	switch {
	case len(sig.issuerFPR) == 20:
		return strings.ToUpper(hex.EncodeToString(sig.issuerFPR[12:])), nil
	case len(sig.issuer) == 8:
		return strings.ToUpper(hex.EncodeToString(sig.issuer)), nil
	}
	return "", nil
}

// parseDetachedSignature reads one binary-document signature, armored or not.
func parseDetachedSignature(signature []byte) (*pgpSignature, error) {
	if len(signature) > MaxOpenPGPSignatureBytes {
		return nil, ErrOpenPGP
	}
	var err error
	if bytes.HasPrefix(bytes.TrimSpace(signature), []byte("-----BEGIN ")) {
		if signature, err = dearmorOpenPGP(signature, "PGP SIGNATURE"); err != nil {
			return nil, err
		}
	}
	sigPackets, err := readOpenPGPPackets(signature)
	if err != nil || len(sigPackets) != 1 || sigPackets[0].tag != pgpTagSignature {
		return nil, ErrOpenPGP
	}
	sig, err := parseOpenPGPSignature(sigPackets[0].body)
	if err != nil || sig.kind != pgpBinaryDoc {
		return nil, ErrOpenPGP
	}
	return sig, nil
}

// verifyDetachedDigest checks a signature's message digest against a key's
// primary key and bound signing subkeys.
func verifyDetachedDigest(armoredKey []byte, sig *pgpSignature, digest []byte) (string, error) {
	if len(armoredKey) > MaxOpenPGPKeyBytes {
		return "", ErrOpenPGP
	}
	keyBytes, err := dearmorOpenPGP(armoredKey, "PGP PUBLIC KEY BLOCK")
	if err != nil {
		return "", err
	}
	packets, err := readOpenPGPPackets(keyBytes)
	if err != nil || len(packets) == 0 || packets[0].tag != pgpTagPublicKey {
		return "", ErrOpenPGP
	}
	primary, err := parseOpenPGPKey(packets[0].body)
	if err != nil {
		return "", err
	}
	signers := []*pgpKey{primary}
	for n := 1; n < len(packets); n++ {
		switch packets[n].tag {
		case pgpTagPublicKey:
			return "", ErrOpenPGP // exactly one certificate
		case pgpTagSubkey:
			subkey, err := parseOpenPGPKey(packets[n].body)
			if err != nil {
				continue // unsupported subkeys cannot sign here
			}
			for m := n + 1; m < len(packets) && packets[m].tag == pgpTagSignature; m++ {
				binding, err := parseOpenPGPSignature(packets[m].body)
				if err != nil || binding.kind != pgpSubkeyBind || !binding.hasFlags || binding.flags&0x02 == 0 {
					continue
				}
				data := append(openPGPKeyHashPrefix(primary.body), openPGPKeyHashPrefix(subkey.body)...)
				if primary.verify(binding, data) == nil {
					signers = append(signers, subkey)
					break
				}
			}
		}
	}
	for _, key := range signers {
		if sig.issuer != nil && !bytes.Equal(sig.issuer, key.id) {
			continue
		}
		if sig.issuerFPR != nil && !bytes.Equal(sig.issuerFPR[len(sig.issuerFPR)-8:], key.id) {
			continue
		}
		if key.verifyDigest(sig, digest) == nil {
			return strings.ToUpper(hex.EncodeToString(primary.id)), nil
		}
	}
	return "", ErrOpenPGP
}

// OpenPGPKeyID returns the primary key ID, in uppercase hexadecimal, of an
// ASCII-armored public key that VerifyOpenPGPDetached can use: exactly one
// RSA or Ed25519 certificate.
func OpenPGPKeyID(armoredKey []byte) (string, error) {
	if len(armoredKey) > MaxOpenPGPKeyBytes {
		return "", ErrOpenPGP
	}
	keyBytes, err := dearmorOpenPGP(armoredKey, "PGP PUBLIC KEY BLOCK")
	if err != nil {
		return "", err
	}
	packets, err := readOpenPGPPackets(keyBytes)
	if err != nil || len(packets) == 0 || packets[0].tag != pgpTagPublicKey {
		return "", ErrOpenPGP
	}
	for _, packet := range packets[1:] {
		if packet.tag == pgpTagPublicKey {
			return "", ErrOpenPGP
		}
	}
	primary, err := parseOpenPGPKey(packets[0].body)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(primary.id)), nil
}

func openPGPKeyHashPrefix(body []byte) []byte {
	return append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...)
}

func (k *pgpKey) verify(sig *pgpSignature, data []byte) error {
	h := sig.hash.New()
	h.Write(data)
	return k.verifyDigest(sig, sig.digest(h))
}

// digest finishes a signature's hash over the signed data already written
// to h with its hashed subpackets and trailer.
func (sig *pgpSignature) digest(h hash.Hash) []byte {
	h.Write(sig.hashed)
	trailer := []byte{4, 0xff, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(trailer[2:], uint32(len(sig.hashed)))
	h.Write(trailer)
	return h.Sum(nil)
}

func (k *pgpKey) verifyDigest(sig *pgpSignature, digest []byte) error {
	if !bytes.Equal(digest[:2], sig.left16) {
		return ErrOpenPGP
	}
	switch {
	case k.rsa != nil && sig.rsaSig != nil && (sig.algorithm == pgpRSA || sig.algorithm == pgpRSASignOnly):
		padded := make([]byte, k.rsa.Size())
		if len(sig.rsaSig) > len(padded) {
			return ErrOpenPGP
		}
		copy(padded[len(padded)-len(sig.rsaSig):], sig.rsaSig)
		if rsa.VerifyPKCS1v15(k.rsa, sig.hash, digest, padded) != nil {
			return ErrOpenPGP
		}
		return nil
	case k.ed != nil && sig.edSig != nil && (sig.algorithm == pgpEdDSALegacy || sig.algorithm == pgpEd25519):
		if !ed25519.Verify(k.ed, digest, sig.edSig) {
			return ErrOpenPGP
		}
		return nil
	}
	return ErrOpenPGP
}

func dearmorOpenPGP(data []byte, kind string) ([]byte, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	begin, end := "-----BEGIN "+kind+"-----\n", "-----END "+kind+"-----"
	start := strings.Index(text, begin)
	if start < 0 || strings.TrimSpace(text[:start]) != "" {
		return nil, ErrOpenPGP
	}
	body, rest, ok := strings.Cut(text[start+len(begin):], end)
	if !ok || strings.TrimSpace(rest) != "" {
		return nil, ErrOpenPGP
	}
	lines := strings.Split(body, "\n")
	n := 0
	for ; n < len(lines) && strings.Contains(lines[n], ": "); n++ {
	}
	var encoded, checksum strings.Builder
	for _, line := range lines[n:] {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "="):
			if checksum.Len() > 0 {
				return nil, ErrOpenPGP
			}
			checksum.WriteString(line[1:])
		case checksum.Len() > 0:
			return nil, ErrOpenPGP
		default:
			encoded.WriteString(line)
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded.String())
	if err != nil || len(decoded) == 0 {
		return nil, ErrOpenPGP
	}
	if checksum.Len() > 0 {
		sum, err := base64.StdEncoding.DecodeString(checksum.String())
		crc := openPGPCRC24(decoded)
		if err != nil || len(sum) != 3 || sum[0] != byte(crc>>16) || sum[1] != byte(crc>>8) || sum[2] != byte(crc) {
			return nil, ErrOpenPGP
		}
	}
	return decoded, nil
}

func openPGPCRC24(data []byte) uint32 {
	crc := uint32(0xb704ce)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864cfb
			}
		}
	}
	return crc & 0xffffff
}

func readOpenPGPPackets(data []byte) ([]pgpPacket, error) {
	var packets []pgpPacket
	for len(data) > 0 {
		if len(packets) == openPGPPacketLimit || data[0]&0x80 == 0 {
			return nil, ErrOpenPGP
		}
		var tag byte
		var length, header int
		if data[0]&0x40 != 0 {
			tag = data[0] & 0x3f
			if len(data) < 2 {
				return nil, ErrOpenPGP
			}
			switch first := int(data[1]); {
			case first < 192:
				length, header = first, 2
			case first < 224:
				if len(data) < 3 {
					return nil, ErrOpenPGP
				}
				length, header = (first-192)<<8+int(data[2])+192, 3
			case first == 255:
				if len(data) < 6 {
					return nil, ErrOpenPGP
				}
				length, header = int(binary.BigEndian.Uint32(data[2:6])), 6
			default:
				return nil, ErrOpenPGP // partial lengths are not used by keys or signatures
			}
		} else {
			tag = (data[0] >> 2) & 0x0f
			switch data[0] & 3 {
			case 0:
				if len(data) < 2 {
					return nil, ErrOpenPGP
				}
				length, header = int(data[1]), 2
			case 1:
				if len(data) < 3 {
					return nil, ErrOpenPGP
				}
				length, header = int(binary.BigEndian.Uint16(data[1:3])), 3
			case 2:
				if len(data) < 5 {
					return nil, ErrOpenPGP
				}
				length, header = int(binary.BigEndian.Uint32(data[1:5])), 5
			default:
				return nil, ErrOpenPGP
			}
		}
		if length < 0 || length > len(data)-header {
			return nil, ErrOpenPGP
		}
		packets = append(packets, pgpPacket{tag: tag, body: data[header : header+length]})
		data = data[header+length:]
	}
	return packets, nil
}

func readOpenPGPMPI(data []byte) ([]byte, []byte, error) {
	if len(data) < 2 {
		return nil, nil, ErrOpenPGP
	}
	bits := int(binary.BigEndian.Uint16(data))
	size := (bits + 7) / 8
	if size == 0 || len(data)-2 < size {
		return nil, nil, ErrOpenPGP
	}
	return data[2 : 2+size], data[2+size:], nil
}

func parseOpenPGPKey(body []byte) (*pgpKey, error) {
	if len(body) < 6 || body[0] != 4 {
		return nil, ErrOpenPGP
	}
	sum := sha1.Sum(openPGPKeyHashPrefix(body))
	key := &pgpKey{body: body, id: sum[12:]}
	material := body[6:]
	switch body[5] {
	case pgpRSA, pgpRSASignOnly:
		n, rest, err := readOpenPGPMPI(material)
		if err != nil {
			return nil, err
		}
		e, rest, err := readOpenPGPMPI(rest)
		if err != nil || len(rest) != 0 || len(n) < 256 || len(n) > 1024 || len(e) > 4 {
			return nil, ErrOpenPGP
		}
		exponent := new(big.Int).SetBytes(e)
		if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > 1<<31-1 {
			return nil, ErrOpenPGP
		}
		key.rsa = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}
	case pgpEdDSALegacy:
		if len(material) < 1 || int(material[0]) != len(pgpEd25519OID) || len(material) < 1+len(pgpEd25519OID) ||
			!bytes.Equal(material[1:1+len(pgpEd25519OID)], pgpEd25519OID) {
			return nil, ErrOpenPGP
		}
		point, rest, err := readOpenPGPMPI(material[1+len(pgpEd25519OID):])
		if err != nil || len(rest) != 0 || len(point) != 33 || point[0] != 0x40 {
			return nil, ErrOpenPGP
		}
		key.ed = ed25519.PublicKey(bytes.Clone(point[1:]))
	case pgpEd25519:
		if len(material) != ed25519.PublicKeySize {
			return nil, ErrOpenPGP
		}
		key.ed = ed25519.PublicKey(bytes.Clone(material))
	default:
		return nil, ErrOpenPGP
	}
	return key, nil
}

func parseOpenPGPSignature(body []byte) (*pgpSignature, error) {
	if len(body) < 6 || body[0] != 4 {
		return nil, ErrOpenPGP
	}
	sig := &pgpSignature{kind: body[1], algorithm: body[2]}
	switch body[3] {
	case 8:
		sig.hash = crypto.SHA256
	case 9:
		sig.hash = crypto.SHA384
	case 10:
		sig.hash = crypto.SHA512
	case 11:
		sig.hash = crypto.SHA224
	default:
		return nil, ErrOpenPGP // MD5, SHA-1 and RIPEMD-160 signatures are refused
	}
	hashedLength := int(binary.BigEndian.Uint16(body[4:6]))
	if len(body) < 6+hashedLength+2 {
		return nil, ErrOpenPGP
	}
	sig.hashed = body[:6+hashedLength]
	if err := sig.subpackets(body[6:6+hashedLength], true); err != nil {
		return nil, err
	}
	rest := body[6+hashedLength:]
	unhashedLength := int(binary.BigEndian.Uint16(rest))
	if len(rest) < 2+unhashedLength+2 {
		return nil, ErrOpenPGP
	}
	if err := sig.subpackets(rest[2:2+unhashedLength], false); err != nil {
		return nil, err
	}
	rest = rest[2+unhashedLength:]
	sig.left16, rest = rest[:2], rest[2:]
	switch sig.algorithm {
	case pgpRSA, pgpRSASignOnly:
		s, tail, err := readOpenPGPMPI(rest)
		if err != nil || len(tail) != 0 {
			return nil, ErrOpenPGP
		}
		sig.rsaSig = s
	case pgpEdDSALegacy:
		r, tail, err := readOpenPGPMPI(rest)
		if err != nil {
			return nil, err
		}
		s, tail, err := readOpenPGPMPI(tail)
		if err != nil || len(tail) != 0 || len(r) > 32 || len(s) > 32 {
			return nil, ErrOpenPGP
		}
		sig.edSig = make([]byte, ed25519.SignatureSize)
		copy(sig.edSig[32-len(r):32], r)
		copy(sig.edSig[64-len(s):], s)
	case pgpEd25519:
		if len(rest) != ed25519.SignatureSize {
			return nil, ErrOpenPGP
		}
		sig.edSig = bytes.Clone(rest)
	default:
		return nil, ErrOpenPGP
	}
	return sig, nil
}

func (sig *pgpSignature) subpackets(data []byte, hashed bool) error {
	for len(data) > 0 {
		var length, header int
		switch first := int(data[0]); {
		case first < 192:
			length, header = first, 1
		case first < 255:
			if len(data) < 2 {
				return ErrOpenPGP
			}
			length, header = (first-192)<<8+int(data[1])+192, 2
		default:
			if len(data) < 5 {
				return ErrOpenPGP
			}
			length, header = int(binary.BigEndian.Uint32(data[1:5])), 5
		}
		if length < 1 || length > len(data)-header {
			return ErrOpenPGP
		}
		kind, value := data[header]&0x7f, data[header+1:header+length]
		critical := data[header]&0x80 != 0
		switch kind {
		case 2, 3, 9, 11, 21, 22, 23, 25, 32:
			// creation and expiry times, preferences, primary flag and embedded
			// signatures are evaluated by clients.
		case 16:
			if len(value) != 8 {
				return ErrOpenPGP
			}
			sig.issuer = bytes.Clone(value)
		case 27:
			if hashed && len(value) > 0 {
				sig.flags, sig.hasFlags = value[0], true
			}
		case 33:
			if len(value) != 21 || value[0] != 4 {
				return ErrOpenPGP
			}
			sig.issuerFPR = bytes.Clone(value[1:])
		default:
			if critical {
				return ErrOpenPGP
			}
		}
		data = data[header+length:]
	}
	return nil
}
