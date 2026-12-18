// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	gocrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

// Offline verification of Sigstore bundles signed keylessly with a Fulcio
// certificate and recorded in a Rekor transparency log (ADR 0175), against a
// Sigstore trusted root the operator supplies. cratectl verifies publishers'
// signatures and signs nothing.

// ErrSigstoreBundle reports a bundle that does not verify against the
// trusted root for any accepted identity.
var ErrSigstoreBundle = errors.New("Sigstore bundle does not verify for an accepted identity")

// ErrSigstoreTrustedRoot reports an unusable trusted root.
var ErrSigstoreTrustedRoot = errors.New("invalid Sigstore trusted root")

// MaxSigstoreTrustedRootBytes bounds a trusted_root.json.
const MaxSigstoreTrustedRootBytes = 1 << 20

// Fulcio certificate extensions naming the OIDC issuer.
var (
	fulcioIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	fulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

// SigstoreTrustedRoot holds the Fulcio certificate authorities and Rekor
// transparency logs of a Sigstore trusted_root.json.
type SigstoreTrustedRoot struct {
	authorities []sigstoreAuthority
	logs        map[string]sigstoreLog
}

type sigstoreAuthority struct {
	roots, intermediates *x509.CertPool
	start, end           time.Time
}

type sigstoreLog struct {
	key        any
	start, end time.Time
}

type sigstoreValidity struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func (v sigstoreValidity) parse() (time.Time, time.Time, bool) {
	start, err := time.Parse(time.RFC3339Nano, v.Start)
	if err != nil {
		return start, time.Time{}, false
	}
	var end time.Time
	if v.End != "" {
		if end, err = time.Parse(time.RFC3339Nano, v.End); err != nil {
			return start, end, false
		}
	}
	return start, end, true
}

func within(t, start, end time.Time) bool {
	return !t.Before(start) && (end.IsZero() || !t.After(end))
}

// ParseSigstoreTrustedRoot reads a trusted_root.json: its certificate
// authorities, each chain's last certificate its root, and its transparency
// logs' public keys by log ID.
func ParseSigstoreTrustedRoot(data []byte) (*SigstoreTrustedRoot, error) {
	if len(data) > MaxSigstoreTrustedRootBytes {
		return nil, ErrSigstoreTrustedRoot
	}
	var raw struct {
		MediaType string `json:"mediaType"`
		Tlogs     []struct {
			PublicKey struct {
				RawBytes string           `json:"rawBytes"`
				ValidFor sigstoreValidity `json:"validFor"`
			} `json:"publicKey"`
			LogID struct {
				KeyID string `json:"keyId"`
			} `json:"logId"`
		} `json:"tlogs"`
		Authorities []struct {
			CertChain struct {
				Certificates []struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"certChain"`
			ValidFor sigstoreValidity `json:"validFor"`
		} `json:"certificateAuthorities"`
	}
	if json.Unmarshal(data, &raw) != nil || !strings.HasPrefix(raw.MediaType, "application/vnd.dev.sigstore.trustedroot") || len(raw.Tlogs) > 64 || len(raw.Authorities) > 64 {
		return nil, ErrSigstoreTrustedRoot
	}
	root := &SigstoreTrustedRoot{logs: map[string]sigstoreLog{}}
	for _, t := range raw.Tlogs {
		der, err := base64.StdEncoding.DecodeString(t.PublicKey.RawBytes)
		if err != nil {
			return nil, ErrSigstoreTrustedRoot
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, ErrSigstoreTrustedRoot
		}
		start, end, ok := t.PublicKey.ValidFor.parse()
		if !ok || t.LogID.KeyID == "" {
			return nil, ErrSigstoreTrustedRoot
		}
		root.logs[t.LogID.KeyID] = sigstoreLog{key: key, start: start, end: end}
	}
	for _, a := range raw.Authorities {
		chain := a.CertChain.Certificates
		if len(chain) == 0 || len(chain) > 8 {
			return nil, ErrSigstoreTrustedRoot
		}
		authority := sigstoreAuthority{roots: x509.NewCertPool(), intermediates: x509.NewCertPool()}
		for n, c := range chain {
			der, err := base64.StdEncoding.DecodeString(c.RawBytes)
			if err != nil {
				return nil, ErrSigstoreTrustedRoot
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, ErrSigstoreTrustedRoot
			}
			if n == len(chain)-1 {
				authority.roots.AddCert(certificate)
			} else {
				authority.intermediates.AddCert(certificate)
			}
		}
		var ok bool
		if authority.start, authority.end, ok = a.ValidFor.parse(); !ok {
			return nil, ErrSigstoreTrustedRoot
		}
		root.authorities = append(root.authorities, authority)
	}
	if len(root.logs) == 0 || len(root.authorities) == 0 {
		return nil, ErrSigstoreTrustedRoot
	}
	return root, nil
}

// SigstoreIdentity accepts a certificate one OIDC issuer issued whose
// subject alternative name (a URI or email) begins with SubjectPrefix, such
// as a GitHub repository's workflows:
// https://github.com/OWNER/REPO/.github/workflows/.
type SigstoreIdentity struct {
	Issuer        string `json:"issuer"`
	SubjectPrefix string `json:"subject_prefix"`
}

// Valid reports whether an identity names an issuer and a subject prefix.
func (s SigstoreIdentity) Valid() bool {
	return strings.HasPrefix(s.Issuer, "https://") && len(s.Issuer) <= 512 && s.SubjectPrefix != "" && len(s.SubjectPrefix) <= 1024 &&
		!strings.ContainsAny(s.Issuer+s.SubjectPrefix, " \t\r\n\x00")
}

// SigstoreSignature is a verified bundle: its DSSE payload, or for a message
// signature the SHA-256 of the signed bytes, the certificate identity that
// matched, and when the transparency log recorded it.
type SigstoreSignature struct {
	PayloadType   string
	Payload       []byte
	MessageSHA256 string
	Subject       string
	Issuer        string
	Integrated    time.Time
	LogIndex      int64
}

// VerifySigstoreBundle verifies, offline, a Sigstore bundle (v0.1 to v0.3)
// signed with a Fulcio certificate:
//   - its Rekor entry's signed entry timestamp verifies under a trusted log's
//     key, the log was trusted then, and the entry binds this envelope's
//     payload and signature to this certificate;
//   - the certificate chains to a trusted certificate authority for code
//     signing at the time the log recorded the entry;
//   - the certificate's issuer and a subject alternative name match one of
//     identities;
//   - the DSSE envelope's signature verifies under the certificate's key.
//
// An entry's inclusion proof, when the bundle carries one, must also reach a
// root hash that a checkpoint the log signed names. Certificate
// transparency (SCTs) is not checked.
func VerifySigstoreBundle(root *SigstoreTrustedRoot, bundle []byte, identities []SigstoreIdentity) (SigstoreSignature, error) {
	var out SigstoreSignature
	if root == nil || len(bundle) > MaxDSSEBytes || len(identities) == 0 {
		return out, ErrSigstoreBundle
	}
	var b struct {
		MediaType            string `json:"mediaType"`
		VerificationMaterial struct {
			Certificate *struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			Chain *struct {
				Certificates []struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"x509CertificateChain"`
			Entries []struct {
				LogIndex string `json:"logIndex"`
				LogID    struct {
					KeyID string `json:"keyId"`
				} `json:"logId"`
				KindVersion struct {
					Kind    string `json:"kind"`
					Version string `json:"version"`
				} `json:"kindVersion"`
				IntegratedTime string `json:"integratedTime"`
				Promise        *struct {
					SignedEntryTimestamp string `json:"signedEntryTimestamp"`
				} `json:"inclusionPromise"`
				Proof *inclusionProof `json:"inclusionProof"`
				Body  string          `json:"canonicalizedBody"`
			} `json:"tlogEntries"`
		} `json:"verificationMaterial"`
		Envelope         DSSEEnvelope `json:"dsseEnvelope"`
		MessageSignature *struct {
			MessageDigest struct {
				Algorithm string `json:"algorithm"`
				Digest    string `json:"digest"`
			} `json:"messageDigest"`
			Signature string `json:"signature"`
		} `json:"messageSignature"`
	}
	if json.Unmarshal(bundle, &b) != nil || !strings.HasPrefix(b.MediaType, "application/vnd.dev.sigstore.bundle") ||
		(len(b.Envelope.Signatures) == 1) == (b.MessageSignature != nil) || len(b.VerificationMaterial.Entries) == 0 || len(b.VerificationMaterial.Entries) > 8 {
		return out, ErrSigstoreBundle
	}
	var leafRaw string
	switch material := b.VerificationMaterial; {
	case material.Certificate != nil:
		leafRaw = material.Certificate.RawBytes
	case material.Chain != nil && len(material.Chain.Certificates) > 0:
		leafRaw = material.Chain.Certificates[0].RawBytes
	default:
		return out, ErrSigstoreBundle
	}
	leafDER, err := base64.StdEncoding.DecodeString(leafRaw)
	if err != nil {
		return out, ErrSigstoreBundle
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return out, ErrSigstoreBundle
	}
	// What the certificate's key signed: a DSSE envelope's pre-authentication
	// encoding, or the SHA-256 of a message.
	var payload, signature, messageDigest []byte
	var encodedSignature string
	if b.MessageSignature != nil {
		messageDigest, err = base64.StdEncoding.DecodeString(b.MessageSignature.MessageDigest.Digest)
		if err != nil || b.MessageSignature.MessageDigest.Algorithm != "SHA2_256" || len(messageDigest) != sha256.Size {
			return out, ErrSigstoreBundle
		}
		encodedSignature = b.MessageSignature.Signature
	} else {
		if payload, err = base64.StdEncoding.DecodeString(b.Envelope.Payload); err != nil || b.Envelope.PayloadType == "" {
			return out, ErrSigstoreBundle
		}
		encodedSignature = b.Envelope.Signatures[0].Sig
	}
	signature, err = base64.StdEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) == 0 {
		return out, ErrSigstoreBundle
	}

	// The first entry a trusted log promised, for this envelope and leaf.
	integrated, logIndex, recorded := time.Time{}, int64(0), false
	for _, e := range b.VerificationMaterial.Entries {
		log, ok := root.logs[e.LogID.KeyID]
		if !ok || e.Promise == nil {
			continue
		}
		seconds, err1 := strconv.ParseInt(e.IntegratedTime, 10, 64)
		index, err2 := strconv.ParseInt(e.LogIndex, 10, 64)
		logID, err3 := base64.StdEncoding.DecodeString(e.LogID.KeyID)
		set, err4 := base64.StdEncoding.DecodeString(e.Promise.SignedEntryTimestamp)
		body, err5 := base64.StdEncoding.DecodeString(e.Body)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || seconds <= 0 || index < 0 {
			continue
		}
		at := time.Unix(seconds, 0).UTC()
		// The promise signs the log's canonical JSON of the entry.
		bodyJSON, _ := json.Marshal(e.Body)
		promised := `{"body":` + string(bodyJSON) + `,"integratedTime":` + strconv.FormatInt(seconds, 10) + `,"logID":"` + hex.EncodeToString(logID) + `","logIndex":` + strconv.FormatInt(index, 10) + `}`
		bound := false
		if messageDigest != nil {
			bound = messageEntryBinds(body, e.KindVersion.Kind, e.KindVersion.Version, messageDigest, encodedSignature, leafDER)
		} else {
			bound = entryBinds(body, e.KindVersion.Kind, e.KindVersion.Version, payload, encodedSignature, leafDER)
		}
		if !within(at, log.start, log.end) || !verifyLogSignature(log.key, []byte(promised), set) || !bound {
			continue
		}
		// An inclusion proof, when the bundle carries one, must verify too.
		if e.Proof != nil && !e.Proof.verify(log.key, logID, body) {
			continue
		}
		integrated, logIndex, recorded = at, index, true
		break
	}
	if !recorded {
		return out, ErrSigstoreBundle
	}

	// The certificate was valid, under a trusted authority, when the log
	// recorded the entry.
	chained := false
	for _, authority := range root.authorities {
		if !within(integrated, authority.start, authority.end) {
			continue
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: authority.roots, Intermediates: authority.intermediates, CurrentTime: integrated,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err == nil {
			chained = true
			break
		}
	}
	if !chained {
		return out, ErrSigstoreBundle
	}

	issuer := ""
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(fulcioIssuerV2):
			var value string
			if rest, err := asn1.UnmarshalWithParams(ext.Value, &value, "utf8"); err == nil && len(rest) == 0 {
				issuer = value
			}
		case ext.Id.Equal(fulcioIssuerV1) && issuer == "":
			issuer = string(ext.Value)
		}
	}
	subjects := append([]string{}, leaf.EmailAddresses...)
	for _, u := range leaf.URIs {
		subjects = append(subjects, u.String())
	}
	matched := ""
	for _, identity := range identities {
		if !identity.Valid() || identity.Issuer != issuer {
			continue
		}
		for _, subject := range subjects {
			if strings.HasPrefix(subject, identity.SubjectPrefix) {
				matched = subject
				break
			}
		}
		if matched != "" {
			break
		}
	}
	if matched == "" {
		return out, ErrSigstoreBundle
	}

	if messageDigest != nil {
		// A message signature signs the message's SHA-256 directly.
		if !verifyDigestSignature(leaf.PublicKey, messageDigest, signature) {
			return out, ErrSigstoreBundle
		}
		return SigstoreSignature{MessageSHA256: hex.EncodeToString(messageDigest), Subject: matched, Issuer: issuer, Integrated: integrated, LogIndex: logIndex}, nil
	}
	if !verifyCertificateKey(leaf.PublicKey, dssePAE(b.Envelope.PayloadType, payload), signature) {
		return out, ErrSigstoreBundle
	}
	return SigstoreSignature{PayloadType: b.Envelope.PayloadType, Payload: payload, Subject: matched, Issuer: issuer, Integrated: integrated, LogIndex: logIndex}, nil
}

// verifyDigestSignature verifies a signature over a SHA-256 digest with an
// ECDSA P-256 or RSA key, as message signatures are made.
func verifyDigestSignature(key any, digest, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() && ecdsa.VerifyASN1(k, digest, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, gocrypto.SHA256, digest, signature) == nil || rsa.VerifyPSS(k, gocrypto.SHA256, digest, signature, nil) == nil
	}
	return false
}

// messageEntryBinds checks that a hashedrekord 0.0.1 entry records this
// message digest, this signature (base64, as the bundle carries it) and this
// certificate.
func messageEntryBinds(body []byte, kind, version string, digest []byte, signature string, leafDER []byte) bool {
	if kind != "hashedrekord" || version != "0.0.1" {
		return false
	}
	var e struct {
		Kind, APIVersion string
		Spec             struct {
			Data struct {
				Hash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
			Signature struct {
				Content   string `json:"content"`
				PublicKey struct {
					Content string `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
		} `json:"spec"`
	}
	if json.Unmarshal(body, &e) != nil || e.Kind != kind || e.APIVersion != version || e.Spec.Data.Hash.Algorithm != "sha256" ||
		e.Spec.Data.Hash.Value != hex.EncodeToString(digest) || e.Spec.Signature.Content != signature {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(e.Spec.Signature.PublicKey.Content)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	return block != nil && bytes.Equal(block.Bytes, leafDER)
}

// inclusionProof is a Rekor entry's Merkle inclusion proof and the signed
// checkpoint of the tree it proves inclusion in.
type inclusionProof struct {
	LogIndex   string   `json:"logIndex"`
	RootHash   string   `json:"rootHash"`
	TreeSize   string   `json:"treeSize"`
	Hashes     []string `json:"hashes"`
	Checkpoint struct {
		Envelope string `json:"envelope"`
	} `json:"checkpoint"`
}

// verify checks that the entry body's leaf hash, along the proof's audit
// path (RFC 6962), reaches the root hash, and that the log signed a
// checkpoint naming that root and tree size.
func (p *inclusionProof) verify(key any, logID, body []byte) bool {
	index, err1 := strconv.ParseUint(p.LogIndex, 10, 64)
	size, err2 := strconv.ParseUint(p.TreeSize, 10, 64)
	root, err3 := base64.StdEncoding.DecodeString(p.RootHash)
	if err1 != nil || err2 != nil || err3 != nil || index >= size || len(root) != sha256.Size || len(p.Hashes) > 64 {
		return false
	}
	path := make([][]byte, 0, len(p.Hashes))
	for _, h := range p.Hashes {
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil || len(raw) != sha256.Size {
			return false
		}
		path = append(path, raw)
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	computed, ok := merkleRoot(index, size, leaf[:], path)
	if !ok || !bytes.Equal(computed, root) {
		return false
	}
	return verifyCheckpoint(key, logID, p.Checkpoint.Envelope, size, root)
}

// merkleRoot computes a tree's root from a leaf hash and its inclusion
// proof (RFC 6962 section 2.1.1, as RFC 9162 restates it).
func merkleRoot(index, size uint64, leaf []byte, proof [][]byte) ([]byte, bool) {
	inner := bits.Len64(index ^ (size - 1))
	border := bits.OnesCount64(index >> uint(inner))
	if len(proof) != inner+border {
		return nil, false
	}
	hash := func(left, right []byte) []byte {
		sum := sha256.Sum256(append(append([]byte{1}, left...), right...))
		return sum[:]
	}
	seed := leaf
	for i, h := range proof[:inner] {
		if (index>>uint(i))&1 == 0 {
			seed = hash(seed, h)
		} else {
			seed = hash(h, seed)
		}
	}
	for _, h := range proof[inner:] {
		seed = hash(h, seed)
	}
	return seed, true
}

// verifyCheckpoint verifies a signed note checkpoint: its first lines name
// the log, the tree size and the root hash; a signature line by the log,
// whose key hint is the log ID's first four bytes, signs the text before
// the blank line.
func verifyCheckpoint(key any, logID []byte, envelope string, size uint64, root []byte) bool {
	text, signatures, found := strings.Cut(envelope, "\n\n")
	if !found || len(envelope) > 8192 || len(logID) < 4 {
		return false
	}
	text += "\n"
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 || lines[1] != strconv.FormatUint(size, 10) || lines[2] != base64.StdEncoding.EncodeToString(root) {
		return false
	}
	for _, line := range strings.Split(strings.TrimSuffix(signatures, "\n"), "\n") {
		fields := strings.Fields(strings.TrimPrefix(line, "\u2014 "))
		if !strings.HasPrefix(line, "\u2014 ") || len(fields) != 2 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(raw) < 5 || !bytes.Equal(raw[:4], logID[:4]) {
			continue
		}
		if verifyLogSignature(key, []byte(text), raw[4:]) {
			return true
		}
	}
	return false
}

// verifyLogSignature verifies a transparency log's signature.
func verifyLogSignature(key any, message, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(message)
		if k.Curve == elliptic.P384() {
			sum := sha512.Sum384(message)
			return ecdsa.VerifyASN1(k, sum[:], signature)
		}
		return ecdsa.VerifyASN1(k, digest[:], signature)
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, signature)
	}
	return false
}

// verifyCertificateKey verifies a signature under a certificate's key,
// hashing with the digest its curve pairs with.
func verifyCertificateKey(key any, message, signature []byte) bool {
	if k, ok := key.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P384() {
		sum := sha512.Sum384(message)
		return ecdsa.VerifyASN1(k, sum[:], signature)
	}
	return verifyWithKey(key, message, signature)
}

// entryBinds checks that a Rekor entry body records this payload, this
// envelope signature (base64, as the bundle carries it) and this
// certificate. It reads dsse 0.0.1 and intoto 0.0.2 entries.
func entryBinds(body []byte, kind, version string, payload []byte, signature string, leafDER []byte) bool {
	payloadHash := sha256.Sum256(payload)
	certifies := func(encoded string) bool {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return false
		}
		block, _ := pem.Decode(raw)
		return block != nil && bytes.Equal(block.Bytes, leafDER)
	}
	type hash struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	}
	switch {
	case kind == "dsse" && version == "0.0.1":
		var e struct {
			Kind, APIVersion string
			Spec             struct {
				PayloadHash hash `json:"payloadHash"`
				Signatures  []struct {
					Signature string `json:"signature"`
					Verifier  string `json:"verifier"`
				} `json:"signatures"`
			} `json:"spec"`
		}
		if json.Unmarshal(body, &e) != nil || e.Kind != kind || e.APIVersion != version || e.Spec.PayloadHash.Algorithm != "sha256" ||
			e.Spec.PayloadHash.Value != hex.EncodeToString(payloadHash[:]) || len(e.Spec.Signatures) != 1 {
			return false
		}
		return e.Spec.Signatures[0].Signature == signature && certifies(e.Spec.Signatures[0].Verifier)
	case kind == "intoto" && version == "0.0.2":
		var e struct {
			Kind, APIVersion string
			Spec             struct {
				Content struct {
					PayloadHash hash `json:"payloadHash"`
					Envelope    struct {
						Signatures []struct {
							Sig       string `json:"sig"`
							PublicKey string `json:"publicKey"`
						} `json:"signatures"`
					} `json:"envelope"`
				} `json:"content"`
			} `json:"spec"`
		}
		if json.Unmarshal(body, &e) != nil || e.Kind != kind || e.APIVersion != version || e.Spec.Content.PayloadHash.Algorithm != "sha256" ||
			e.Spec.Content.PayloadHash.Value != hex.EncodeToString(payloadHash[:]) || len(e.Spec.Content.Envelope.Signatures) != 1 {
			return false
		}
		// intoto entries carry the signature base64-encoded once more.
		recorded, err := base64.StdEncoding.DecodeString(e.Spec.Content.Envelope.Signatures[0].Sig)
		return err == nil && string(recorded) == signature && certifies(e.Spec.Content.Envelope.Signatures[0].PublicKey)
	}
	return false
}

// PEP740Attestation is one attestation of a PEP 740 provenance object, as
// a Python index serves it: a Fulcio certificate, its transparency log
// entries and a DSSE envelope whose payload is an in-toto statement.
type PEP740Attestation struct {
	Version              int `json:"version"`
	VerificationMaterial struct {
		Certificate         string            `json:"certificate"`
		TransparencyEntries []json.RawMessage `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

// VerifyPEP740Attestation verifies a PEP 740 attestation as the Sigstore
// bundle it represents (see VerifySigstoreBundle).
func VerifyPEP740Attestation(root *SigstoreTrustedRoot, attestation PEP740Attestation, identities []SigstoreIdentity) (SigstoreSignature, error) {
	if attestation.Version != 1 || len(attestation.VerificationMaterial.TransparencyEntries) == 0 {
		return SigstoreSignature{}, ErrSigstoreBundle
	}
	bundle, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]string{"rawBytes": attestation.VerificationMaterial.Certificate},
			"tlogEntries": attestation.VerificationMaterial.TransparencyEntries,
		},
		"dsseEnvelope": map[string]any{"payload": attestation.Envelope.Statement, "payloadType": "application/vnd.in-toto+json",
			"signatures": []map[string]string{{"sig": attestation.Envelope.Signature}}},
	})
	if err != nil {
		return SigstoreSignature{}, ErrSigstoreBundle
	}
	return VerifySigstoreBundle(root, bundle, identities)
}
