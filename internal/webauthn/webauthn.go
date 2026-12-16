// SPDX-License-Identifier: BUSL-1.1

// Package webauthn parses and checks the WebAuthn ceremonies cratectl uses
// for passkey sign-in (ADR 0143): registration with "none" attestation and
// authentication with user verification. Signatures are verified in
// internal/crypto.
package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Flags in authenticator data.
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40
	flagExtensions   = 0x80
)

var b64 = base64.RawURLEncoding

// Decode reads base64url with or without padding.
func Decode(s string) ([]byte, error) {
	return b64.DecodeString(string(bytes.TrimRight([]byte(s), "=")))
}

// ClientData checks a clientDataJSON for the ceremony type, challenge and
// origin.
func ClientData(raw []byte, ceremony string, challenge []byte, origin string) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &c) != nil {
		return errors.New("unreadable client data")
	}
	got, err := Decode(c.Challenge)
	if c.Type != ceremony || err != nil || !bytes.Equal(got, challenge) || c.Origin != origin || c.CrossOrigin {
		return errors.New("the client data is not for this ceremony, challenge or origin")
	}
	return nil
}

// AuthData is parsed authenticator data.
type AuthData struct {
	Raw          []byte
	Flags        byte
	SignCount    uint32
	CredentialID []byte
	Key          crypt.COSEKey
	KeyBytes     []byte
}

// ParseAuthData parses authenticator data, requiring the RP ID hash, user
// presence and user verification.
func ParseAuthData(raw []byte, rpID string, attested bool) (AuthData, error) {
	a := AuthData{Raw: raw}
	if len(raw) < 37 || len(raw) > 4096 {
		return a, errors.New("authenticator data has the wrong length")
	}
	if !bytes.Equal(raw[:32], crypt.Sum256([]byte(rpID))) {
		return a, errors.New("the passkey belongs to another site")
	}
	a.Flags, a.SignCount = raw[32], binary.BigEndian.Uint32(raw[33:37])
	if a.Flags&flagUserPresent == 0 || a.Flags&flagUserVerified == 0 {
		return a, errors.New("the authenticator did not verify the user")
	}
	rest := raw[37:]
	if attested {
		if a.Flags&flagAttested == 0 || len(rest) < 18 {
			return a, errors.New("no attested credential data")
		}
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		if n < 16 || n > 1023 || len(rest) < 18+n {
			return a, errors.New("invalid credential ID")
		}
		a.CredentialID = rest[18 : 18+n]
		d := &decoder{data: rest[18+n:]}
		key, err := d.value(0)
		if err != nil {
			return a, err
		}
		a.KeyBytes = rest[18+n : 18+n+d.pos]
		if a.Key, err = coseKey(key); err != nil {
			return a, err
		}
		rest = d.data[d.pos:]
	}
	if a.Flags&flagExtensions != 0 {
		d := &decoder{data: rest}
		if _, err := d.value(0); err != nil {
			return a, err
		}
		rest = d.data[d.pos:]
	}
	if len(rest) != 0 {
		return a, errors.New("trailing authenticator data")
	}
	return a, nil
}

// ParseAttestation reads an attestationObject with "none" attestation.
func ParseAttestation(raw []byte, rpID string) (AuthData, error) {
	if len(raw) > 8192 {
		return AuthData{}, errors.New("attestation is too large")
	}
	d := &decoder{data: raw}
	v, err := d.value(0)
	m, ok := v.(map[any]any)
	if err != nil || !ok || d.pos != len(raw) {
		return AuthData{}, errors.New("unreadable attestation")
	}
	format, _ := m["fmt"].(string)
	statement, _ := m["attStmt"].(map[any]any)
	authData, _ := m["authData"].([]byte)
	if format != "none" || statement == nil || len(statement) != 0 {
		return AuthData{}, errors.New("request attestation \"none\"")
	}
	return ParseAuthData(authData, rpID, true)
}

// CredentialID decodes and bounds a credential ID.
func CredentialID(s string) (string, error) {
	raw, err := Decode(s)
	if err != nil || len(raw) < 16 || len(raw) > 1023 {
		return "", errors.New("invalid credential ID")
	}
	return b64.EncodeToString(raw), nil
}

// Encode is base64url without padding.
func Encode(b []byte) string { return b64.EncodeToString(b) }

// ParseKey reads a stored COSE key.
func ParseKey(raw []byte) (crypt.COSEKey, error) {
	d := &decoder{data: raw}
	v, err := d.value(0)
	if err != nil || d.pos != len(raw) {
		return crypt.COSEKey{}, errors.New("unreadable stored key")
	}
	return coseKey(v)
}

func coseKey(v any) (crypt.COSEKey, error) {
	m, ok := v.(map[any]any)
	if !ok {
		return crypt.COSEKey{}, errors.New("the credential key is not a COSE map")
	}
	integer := func(label int64) int64 { n, _ := m[label].(int64); return n }
	bytesOf := func(label int64) []byte { b, _ := m[label].([]byte); return b }
	k := crypt.COSEKey{Kty: integer(1), Alg: integer(3)}
	switch k.Kty {
	case 2, 1:
		k.Crv, k.X, k.Y = integer(-1), bytesOf(-2), bytesOf(-3)
	case 3:
		k.N, k.E = bytesOf(-1), bytesOf(-2)
	}
	return k, k.Check()
}

// decoder is a bounded CBOR (RFC 8949) reader for the subset WebAuthn
// uses: integers, byte and text strings, arrays, maps, booleans and null.
type decoder struct {
	data []byte
	pos  int
}

func (d *decoder) head() (byte, uint64, error) {
	if d.pos >= len(d.data) {
		return 0, 0, errors.New("truncated CBOR")
	}
	b := d.data[d.pos]
	d.pos++
	major, info := b>>5, b&0x1f
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if d.pos+size > len(d.data) {
			return 0, 0, errors.New("truncated CBOR")
		}
		for _, c := range d.data[d.pos : d.pos+size] {
			n = n<<8 | uint64(c)
		}
		d.pos += size
	default:
		return 0, 0, errors.New("indefinite-length CBOR is not accepted")
	}
	return major, n, nil
}

func (d *decoder) value(depth int) (any, error) {
	if depth > 8 {
		return nil, errors.New("CBOR nests too deeply")
	}
	major, n, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if n > math.MaxInt64 {
			return nil, errors.New("CBOR integer out of range")
		}
		return int64(n), nil
	case 1:
		if n > math.MaxInt64 {
			return nil, errors.New("CBOR integer out of range")
		}
		return -1 - int64(n), nil
	case 2, 3:
		if n > uint64(len(d.data)-d.pos) {
			return nil, errors.New("truncated CBOR")
		}
		b := d.data[d.pos : d.pos+int(n)]
		d.pos += int(n)
		if major == 3 {
			return string(b), nil
		}
		return b, nil
	case 4:
		if n > 64 {
			return nil, errors.New("CBOR array too long")
		}
		out := make([]any, 0, n)
		for range n {
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if n > 64 {
			return nil, errors.New("CBOR map too long")
		}
		out := map[any]any{}
		for range n {
			k, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, errors.New("unsupported CBOR map key")
			}
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if _, dup := out[k]; dup {
				return nil, errors.New("duplicate CBOR map key")
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch n {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	return nil, errors.New("unsupported CBOR item")
}
