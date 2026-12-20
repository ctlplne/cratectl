// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/x509"
	"errors"
	"math"
	"slices"
	"time"
	"unicode/utf8"
)

// Notary Project COSE signature envelopes (application/cose): a COSE_Sign1
// message (RFC 9052) whose protected header carries the Notary Project's
// signing scheme and times and whose unprotected header carries the signing
// certificate chain (x5chain, RFC 9360). The CBOR reader (RFC 8949) accepts
// only what such an envelope needs: definite lengths, integers, byte and
// text strings, arrays, maps with integer or text keys, tags and the simple
// values false, true and null, within bounds.

// cborTag is a tagged CBOR data item.
type cborTag struct {
	Number uint64
	Value  any
}

const (
	maxCBORDepth = 16
	maxCBORItems = 4096
)

var errCBOR = errors.New("malformed CBOR")

type cborReader struct {
	data         []byte
	depth, items int
}

// decodeCBOR reads one data item that must span data: integers as int64,
// byte strings as []byte, text strings as string, arrays as []any, maps as
// map[any]any, tags as cborTag, and false, true and null.
func decodeCBOR(data []byte) (any, error) {
	r := &cborReader{data: data}
	v, err := r.value()
	if err != nil || len(r.data) != 0 {
		return nil, errCBOR
	}
	return v, nil
}

func (r *cborReader) value() (any, error) {
	if r.items++; r.items > maxCBORItems || r.depth > maxCBORDepth || len(r.data) == 0 {
		return nil, errCBOR
	}
	initial := r.data[0]
	r.data = r.data[1:]
	major, info := initial>>5, initial&0x1f
	var arg uint64
	switch {
	case info < 24:
		arg = uint64(info)
	case info <= 27:
		if major == 7 {
			// Floating-point and extended simple values.
			return nil, errCBOR
		}
		n := 1 << (info - 24)
		if len(r.data) < n {
			return nil, errCBOR
		}
		for _, b := range r.data[:n] {
			arg = arg<<8 | uint64(b)
		}
		r.data = r.data[n:]
	default:
		// Indefinite lengths and reserved values.
		return nil, errCBOR
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if arg > uint64(len(r.data)) {
			return nil, errCBOR
		}
		raw := r.data[:arg]
		r.data = r.data[arg:]
		if major == 3 {
			if !utf8.Valid(raw) {
				return nil, errCBOR
			}
			return string(raw), nil
		}
		return raw, nil
	case 4:
		// Every item takes at least one byte.
		if arg > uint64(len(r.data)) {
			return nil, errCBOR
		}
		r.depth++
		defer func() { r.depth-- }()
		out := make([]any, 0, arg)
		for range arg {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(len(r.data))/2 {
			return nil, errCBOR
		}
		r.depth++
		defer func() { r.depth-- }()
		out := make(map[any]any, arg)
		for range arg {
			key, err := r.value()
			if err != nil {
				return nil, err
			}
			switch key.(type) {
			case int64, string:
			default:
				return nil, errCBOR
			}
			if _, duplicate := out[key]; duplicate {
				return nil, errCBOR
			}
			if out[key], err = r.value(); err != nil {
				return nil, err
			}
		}
		return out, nil
	case 6:
		r.depth++
		defer func() { r.depth-- }()
		v, err := r.value()
		if err != nil {
			return nil, err
		}
		return cborTag{Number: arg, Value: v}, nil
	default:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, errCBOR
	}
}

// cborBytesHead encodes the head of a byte or text string of length n.
func cborBytesHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= math.MaxUint8:
		return []byte{major<<5 | 24, byte(n)}
	case n <= math.MaxUint16:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	case uint64(n) <= math.MaxUint32:
		return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return []byte{major<<5 | 27, byte(uint64(n) >> 56), byte(uint64(n) >> 48), byte(uint64(n) >> 40), byte(uint64(n) >> 32), byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// coseSign1Input is the Sig_structure a COSE_Sign1 signature covers:
// ["Signature1", protected, external_aad (empty), payload].
func coseSign1Input(protected, payload []byte) []byte {
	out := []byte{0x84}
	out = append(append(out, cborBytesHead(3, len("Signature1"))...), "Signature1"...)
	out = append(append(out, cborBytesHead(2, len(protected))...), protected...)
	out = append(out, 0x40)
	return append(append(out, cborBytesHead(2, len(payload))...), payload...)
}

// coseAlgorithms maps COSE algorithm identifiers (RFC 9053) to the JOSE
// names the Notary Project's verification shares with its JWS envelopes.
var coseAlgorithms = map[int64]string{-7: "ES256", -35: "ES384", -36: "ES512", -37: "PS256", -38: "PS384", -39: "PS512"}

// coseTime reads an epoch-based date-time (tag 1) in whole seconds.
func coseTime(v any) (time.Time, bool) {
	tag, ok := v.(cborTag)
	if !ok || tag.Number != 1 {
		return time.Time{}, false
	}
	seconds, ok := tag.Value.(int64)
	return time.Unix(seconds, 0).UTC(), ok && seconds > 0
}

// VerifyNotationCOSE verifies a Notary Project COSE signature envelope as
// VerifyNotationJWS verifies a JWS one: the x5chain must reach a trusted
// root with code-signing usage at the signing time, or a time-stamp token's
// time under timestamp roots (notationTime), through certificates no
// revocation list refuses (notationRevoked), an expiry must not have
// passed, every critical header must be one the scheme defines, and the
// signature over the Sig_structure must verify under the leaf key. It
// returns the signed target artifact digest.
func VerifyNotationCOSE(envelope []byte, trustedRoots, revocationLists, timestampRoots []string) (string, error) {
	if len(envelope) > MaxDSSEBytes {
		return "", ErrNotation
	}
	roots, err := ParseTrustedCertificates(trustedRoots)
	if err != nil {
		return "", ErrNotation
	}
	lists, err := ParseRevocationLists(revocationLists)
	if err != nil {
		return "", ErrNotation
	}
	v, err := decodeCBOR(envelope)
	if err != nil {
		return "", ErrNotation
	}
	// COSE_Sign1_Tagged, or the untagged message.
	if tag, ok := v.(cborTag); ok {
		if tag.Number != 18 {
			return "", ErrNotation
		}
		v = tag.Value
	}
	message, ok := v.([]any)
	if !ok || len(message) != 4 {
		return "", ErrNotation
	}
	protectedRaw, ok1 := message[0].([]byte)
	unprotected, ok2 := message[1].(map[any]any)
	payload, ok3 := message[2].([]byte)
	signature, ok4 := message[3].([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(protectedRaw) == 0 {
		return "", ErrNotation
	}
	pv, err := decodeCBOR(protectedRaw)
	protected, ok := pv.(map[any]any)
	if err != nil || !ok {
		return "", ErrNotation
	}
	algorithm, _ := protected[int64(1)].(int64)
	alg, known := coseAlgorithms[algorithm]
	if cty, _ := protected[int64(3)].(string); !known || cty != "application/vnd.cncf.notary.payload.v1+json" {
		return "", ErrNotation
	}
	if scheme, _ := protected["io.cncf.notary.signingScheme"].(string); scheme != "notary.x509" {
		return "", ErrNotation
	}
	critical, ok := protected[int64(2)].([]any)
	if !ok || len(critical) == 0 {
		return "", ErrNotation
	}
	for _, c := range critical {
		label, ok := c.(string)
		if !ok || !slices.Contains([]string{"io.cncf.notary.signingScheme", "io.cncf.notary.expiry", "io.cncf.notary.authenticSigningTime"}, label) {
			return "", ErrNotation
		}
		if _, present := protected[label]; !present {
			return "", ErrNotation
		}
	}
	if !slices.Contains(critical, any("io.cncf.notary.signingScheme")) {
		return "", ErrNotation
	}
	signedAt, ok := coseTime(protected["io.cncf.notary.signingTime"])
	if !ok {
		return "", ErrNotation
	}
	if raw, present := protected["io.cncf.notary.expiry"]; present {
		expiry, ok := coseTime(raw)
		if !ok || !slices.Contains(critical, any("io.cncf.notary.expiry")) || !time.Now().Before(expiry) {
			return "", ErrNotation
		}
	}
	var encoded [][]byte
	switch chain := unprotected[int64(33)].(type) {
	case []byte:
		encoded = [][]byte{chain}
	case []any:
		for _, c := range chain {
			der, ok := c.([]byte)
			if !ok {
				return "", ErrNotation
			}
			encoded = append(encoded, der)
		}
	}
	if len(encoded) == 0 || len(encoded) > 8 {
		return "", ErrNotation
	}
	certs := make([]*x509.Certificate, 0, len(encoded))
	for _, der := range encoded {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return "", ErrNotation
		}
		certs = append(certs, cert)
	}
	token, _ := unprotected["io.cncf.notary.timestampSignature"].([]byte)
	at, err := notationTime(signedAt, token, signature, timestampRoots)
	if err != nil || !notationChains(certs, roots, at, lists) || !notationSignature(certs[0], alg, coseSign1Input(protectedRaw, payload), signature) {
		return "", ErrNotation
	}
	return notationTarget(payload)
}

// notationChains reports whether a leaf-first chain reaches a trusted root
// for code signing at the given time, through a chain that no revocation
// list refuses now.
func notationChains(certs []*x509.Certificate, roots *x509.CertPool, signedAt time.Time, lists []*x509.RevocationList) bool {
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: signedAt, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if err != nil {
		return false
	}
	for _, chain := range chains {
		if !notationRevoked(chain, lists, time.Now()) {
			return true
		}
	}
	return false
}

// notationHash is the digest a JOSE-named algorithm signs with.
func notationHash(alg string) (crypto.Hash, bool) {
	switch alg {
	case "PS256", "ES256":
		return crypto.SHA256, true
	case "PS384", "ES384":
		return crypto.SHA384, true
	case "PS512", "ES512":
		return crypto.SHA512, true
	}
	return 0, false
}
