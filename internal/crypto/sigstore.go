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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/bits"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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

// SigstoreTrustedRoot holds the Fulcio certificate authorities, Rekor
// transparency logs and RFC 3161 timestamp authorities of a Sigstore
// trusted_root.json.
type SigstoreTrustedRoot struct {
	authorities []sigstoreAuthority
	logs        map[string]sigstoreLog
	timestamps  []sigstoreTimestampAuthority
}

type sigstoreAuthority struct {
	roots, intermediates *x509.CertPool
	start, end           time.Time
}

// sigstoreLog is a transparency log: its key, the host of its URL, which
// names a Rekor v2 log's checkpoints, and when its key was trusted.
type sigstoreLog struct {
	key        any
	host       string
	start, end time.Time
}

// sigstoreTimestampAuthority is a timestamp authority: its chain's root and
// intermediates, the signing certificate its chain begins with when the
// chain has more than one certificate, and when the trusted root trusts it.
type sigstoreTimestampAuthority struct {
	leaf                 *x509.Certificate
	roots, intermediates *x509.CertPool
	start, end           time.Time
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
// authorities, each chain's last certificate its root; its transparency
// logs' public keys by log ID; and its timestamp authorities, of which one
// without certificates is ignored.
func ParseSigstoreTrustedRoot(data []byte) (*SigstoreTrustedRoot, error) {
	if len(data) > MaxSigstoreTrustedRootBytes {
		return nil, ErrSigstoreTrustedRoot
	}
	var raw struct {
		MediaType string `json:"mediaType"`
		Tlogs     []struct {
			BaseURL   string `json:"baseUrl"`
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
		Timestamps []struct {
			CertChain struct {
				Certificates []struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"certChain"`
			ValidFor sigstoreValidity `json:"validFor"`
		} `json:"timestampAuthorities"`
	}
	if json.Unmarshal(data, &raw) != nil || !strings.HasPrefix(raw.MediaType, "application/vnd.dev.sigstore.trustedroot") || len(raw.Tlogs) > 64 || len(raw.Authorities) > 64 ||
		len(raw.Timestamps) > 64 {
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
		host := ""
		if u, err := url.Parse(t.BaseURL); err == nil {
			host = u.Hostname()
		}
		root.logs[t.LogID.KeyID] = sigstoreLog{key: key, host: host, start: start, end: end}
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
	for _, a := range raw.Timestamps {
		chain := a.CertChain.Certificates
		if len(chain) > 8 {
			return nil, ErrSigstoreTrustedRoot
		}
		if len(chain) == 0 {
			continue
		}
		authority := sigstoreTimestampAuthority{roots: x509.NewCertPool(), intermediates: x509.NewCertPool()}
		for n, c := range chain {
			der, err := base64.StdEncoding.DecodeString(c.RawBytes)
			if err != nil {
				return nil, ErrSigstoreTrustedRoot
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, ErrSigstoreTrustedRoot
			}
			switch {
			case n == len(chain)-1:
				authority.roots.AddCert(certificate)
			case n == 0:
				authority.leaf = certificate
			default:
				authority.intermediates.AddCert(certificate)
			}
		}
		var ok bool
		if authority.start, authority.end, ok = a.ValidFor.parse(); !ok {
			return nil, ErrSigstoreTrustedRoot
		}
		root.timestamps = append(root.timestamps, authority)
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
// signature the digest of the signed bytes; the certificate identity that
// matched; and when it was signed: the transparency log entry's integrated
// time or, for an entry that records none (Rekor v2), its earliest
// timestamp's time.
type SigstoreSignature struct {
	PayloadType string
	Payload     []byte
	// MessageAlgorithm and MessageDigest (hex) are a message signature's
	// digest; MessageSHA256 is that digest when it is a SHA-256.
	MessageAlgorithm string
	MessageDigest    string
	MessageSHA256    string
	Subject          string
	Issuer           string
	Integrated       time.Time
	LogIndex         int64
}

// VerifySigstoreBundle verifies, offline, a Sigstore bundle (v0.1 to v0.3)
// signed with a Fulcio certificate:
//   - an entry of a transparency log the trusted root names records this
//     bundle's signature, its certificate and what it signed. A Rekor v1
//     entry's signed entry timestamp verifies under the log's key, which was
//     trusted at the entry's integrated time. A Rekor v2 entry (hashedrekord
//     0.0.2), which has neither, must be exactly the entry this signature
//     makes and be included in a tree whose checkpoint the log signed;
//   - the signature has a time the bundle proves: a verified Rekor v1
//     entry's integrated time, or an RFC 3161 timestamp over the signature
//     by a timestamp authority the trusted root names. Rekor v2 entries need
//     a timestamp;
//   - at every such time the certificate chains to a trusted certificate
//     authority for code signing;
//   - the certificate's issuer and a subject alternative name match one of
//     identities;
//   - the signature verifies under the certificate's key.
//
// An entry's inclusion proof, which bundles from v0.2 must carry, must
// reach a root hash that a checkpoint the log signed names. A timestamp
// that does not verify adds no time. Certificate transparency (SCTs) is not
// checked.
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
			Timestamps struct {
				RFC3161 []struct {
					SignedTimestamp string `json:"signedTimestamp"`
				} `json:"rfc3161Timestamps"`
			} `json:"timestampVerificationData"`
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
		(len(b.Envelope.Signatures) == 1) == (b.MessageSignature != nil) || len(b.VerificationMaterial.Entries) == 0 || len(b.VerificationMaterial.Entries) > 8 ||
		len(b.VerificationMaterial.Timestamps.RFC3161) > 8 {
		return out, ErrSigstoreBundle
	}
	// Bundles from v0.2 carry inclusion proofs.
	proofRequired := b.MediaType != "application/vnd.dev.sigstore.bundle+json;version=0.1"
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
	// encoding, or the digest of a message.
	var payload, signature, messageDigest []byte
	var messageHash sigstoreHash
	var encodedSignature string
	if b.MessageSignature != nil {
		for _, h := range sigstoreHashes {
			if h.name == b.MessageSignature.MessageDigest.Algorithm {
				messageHash = h
			}
		}
		messageDigest, err = base64.StdEncoding.DecodeString(b.MessageSignature.MessageDigest.Digest)
		if err != nil || messageHash.hash == 0 || len(messageDigest) != messageHash.hash.Size() {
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
	// The digest a Rekor v2 entry records: the message's, or the envelope's
	// pre-authentication encoding hashed as the key's algorithm hashes.
	keyDetails, keyHash, keyKnown := sigstoreKeyDetails(leaf.PublicKey)
	var signedDigest []byte
	switch {
	case !keyKnown:
	case messageDigest != nil && messageHash.hash == keyHash:
		signedDigest = messageDigest
	case messageDigest == nil:
		signedDigest = digestWith(keyHash, dssePAE(b.Envelope.PayloadType, payload))
	}

	// An entry appears once.
	seen := map[string]bool{}
	for _, e := range b.VerificationMaterial.Entries {
		if seen[e.LogID.KeyID+" "+e.LogIndex] {
			return out, ErrSigstoreBundle
		}
		seen[e.LogID.KeyID+" "+e.LogIndex] = true
	}
	// The first entry a trusted log recorded for this signature, and the
	// times the bundle proves.
	var times []time.Time
	integrated, logIndex, recorded := time.Time{}, int64(0), false
	for _, e := range b.VerificationMaterial.Entries {
		log, ok := root.logs[e.LogID.KeyID]
		index, err1 := protoInt(e.LogIndex)
		logID, err2 := base64.StdEncoding.DecodeString(e.LogID.KeyID)
		body, err3 := base64.StdEncoding.DecodeString(e.Body)
		if !ok || err1 != nil || err2 != nil || err3 != nil || index < 0 || (e.Proof == nil && proofRequired) {
			continue
		}
		if e.KindVersion.Kind == "hashedrekord" && e.KindVersion.Version == "0.0.2" {
			// Rekor v2: the entry this signature makes, in a tree the log signed.
			if signedDigest == nil || e.Proof == nil || !bytes.Equal(body, rekorV2HashedRekord(keyDetails, keyHash, signedDigest, signature, leafDER)) ||
				!e.Proof.verifyNote(log, uint64(index), body) {
				continue
			}
			logIndex, recorded = index, true
			break
		}
		bound := false
		if messageDigest != nil {
			bound = messageEntryBinds(body, e.KindVersion.Kind, e.KindVersion.Version, messageHash.entry, messageDigest, encodedSignature, leafDER)
		} else {
			bound = entryBinds(body, e.KindVersion.Kind, e.KindVersion.Version, payload, encodedSignature, leafDER)
		}
		if !bound || (e.Promise == nil && e.Proof == nil) {
			continue
		}
		var at time.Time
		if e.Promise != nil {
			seconds, err1 := strconv.ParseInt(e.IntegratedTime, 10, 64)
			set, err2 := base64.StdEncoding.DecodeString(e.Promise.SignedEntryTimestamp)
			if err1 != nil || err2 != nil || seconds <= 0 {
				continue
			}
			at = time.Unix(seconds, 0).UTC()
			// The promise signs the log's canonical JSON of the entry.
			bodyJSON, _ := json.Marshal(e.Body)
			promised := `{"body":` + string(bodyJSON) + `,"integratedTime":` + strconv.FormatInt(seconds, 10) + `,"logID":"` + hex.EncodeToString(logID) + `","logIndex":` + strconv.FormatInt(index, 10) + `}`
			if !within(at, log.start, log.end) || !verifyLogSignature(log.key, []byte(promised), set) {
				continue
			}
		}
		// An inclusion proof, when the bundle carries one, must verify too.
		if e.Proof != nil && !e.Proof.verify(log.key, logID, body) {
			continue
		}
		if !at.IsZero() {
			times = append(times, at)
		}
		integrated, logIndex, recorded = at, index, true
		break
	}
	if !recorded {
		return out, ErrSigstoreBundle
	}
	for _, t := range b.VerificationMaterial.Timestamps.RFC3161 {
		der, err := base64.StdEncoding.DecodeString(t.SignedTimestamp)
		if err != nil {
			continue
		}
		if at, ok := root.verifyTimestamp(der, signature); ok {
			times = append(times, at)
		}
	}
	if len(times) == 0 {
		return out, ErrSigstoreBundle
	}
	if integrated.IsZero() {
		// An entry without an integrated time is dated by its earliest
		// timestamp.
		integrated = slices.MinFunc(times, time.Time.Compare)
	}

	// The certificate was valid, under a trusted authority, at every time.
	for _, at := range times {
		if !root.certifies(leaf, at) {
			return out, ErrSigstoreBundle
		}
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
		// A message signature signs the message's digest directly, with the
		// digest the key's algorithm pairs with.
		if messageHash.hash != keyHash || !verifyDigestSignature(leaf.PublicKey, keyHash, messageDigest, signature) {
			return out, ErrSigstoreBundle
		}
		out = SigstoreSignature{MessageAlgorithm: messageHash.name, MessageDigest: hex.EncodeToString(messageDigest), Subject: matched, Issuer: issuer,
			Integrated: integrated, LogIndex: logIndex}
		if messageHash.hash == gocrypto.SHA256 {
			out.MessageSHA256 = out.MessageDigest
		}
		return out, nil
	}
	if !verifyCertificateKey(leaf.PublicKey, dssePAE(b.Envelope.PayloadType, payload), signature) {
		return out, ErrSigstoreBundle
	}
	return SigstoreSignature{PayloadType: b.Envelope.PayloadType, Payload: payload, Subject: matched, Issuer: issuer, Integrated: integrated, LogIndex: logIndex}, nil
}

// verifyDigestSignature verifies a signature over a digest with an ECDSA
// or RSA key, as message signatures are made.
func verifyDigestSignature(key any, h gocrypto.Hash, digest, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, h, digest, signature) == nil || rsa.VerifyPSS(k, h, digest, signature, nil) == nil
	}
	return false
}

// sigstoreHash is a digest algorithm as bundles and Rekor v2 entries name
// it, and as Rekor v1 hashedrekord entries do.
type sigstoreHash struct {
	hash        gocrypto.Hash
	name, entry string
}

var sigstoreHashes = []sigstoreHash{
	{gocrypto.SHA256, "SHA2_256", "sha256"},
	{gocrypto.SHA384, "SHA2_384", "sha384"},
	{gocrypto.SHA512, "SHA2_512", "sha512"},
}

// sigstoreKeyDetails names a certificate key's signing algorithm as Rekor v2
// records it, with the digest that algorithm signs.
func sigstoreKeyDetails(key any) (string, gocrypto.Hash, bool) {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "PKIX_ECDSA_P256_SHA_256", gocrypto.SHA256, true
		case elliptic.P384():
			return "PKIX_ECDSA_P384_SHA_384", gocrypto.SHA384, true
		case elliptic.P521():
			return "PKIX_ECDSA_P521_SHA_512", gocrypto.SHA512, true
		}
	case *rsa.PublicKey:
		switch bits := k.N.BitLen(); bits {
		case 2048, 3072, 4096:
			return "PKIX_RSA_PKCS1V15_" + strconv.Itoa(bits) + "_SHA256", gocrypto.SHA256, true
		}
	}
	return "", 0, false
}

// rekorV2HashedRekord is the hashedrekord 0.0.2 entry Rekor v2 records for a
// certificate's signature over a digest, in the RFC 8785 canonical JSON
// whose leaf hash the log's tree commits to.
func rekorV2HashedRekord(keyDetails string, h gocrypto.Hash, digest, signature, certificate []byte) []byte {
	algorithm := ""
	for _, s := range sigstoreHashes {
		if s.hash == h {
			algorithm = s.name
		}
	}
	b64 := base64.StdEncoding.EncodeToString
	return []byte(`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"` + algorithm + `","digest":"` + b64(digest) +
		`"},"signature":{"content":"` + b64(signature) + `","verifier":{"keyDetails":"` + keyDetails + `","x509Certificate":{"rawBytes":"` + b64(certificate) + `"}}}}}}`)
}

// protoInt reads a protobuf JSON int64, which is omitted when zero.
func protoInt(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

// certifies reports whether a certificate chains, at t, to a certificate
// authority the trusted root trusted then, for code signing.
func (root *SigstoreTrustedRoot) certifies(leaf *x509.Certificate, t time.Time) bool {
	for _, authority := range root.authorities {
		if !within(t, authority.start, authority.end) {
			continue
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: authority.roots, Intermediates: authority.intermediates, CurrentTime: t,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err == nil {
			return true
		}
	}
	return false
}

// messageEntryBinds checks that a hashedrekord 0.0.1 entry records this
// message digest (algorithm as such entries name it), this signature
// (base64, as the bundle carries it) and this certificate.
func messageEntryBinds(body []byte, kind, version, algorithm string, digest []byte, signature string, leafDER []byte) bool {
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
	if json.Unmarshal(body, &e) != nil || e.Kind != kind || e.APIVersion != version || e.Spec.Data.Hash.Algorithm != algorithm ||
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
	index, err1 := protoInt(p.LogIndex)
	size, err2 := strconv.ParseUint(p.TreeSize, 10, 64)
	root, err3 := base64.StdEncoding.DecodeString(p.RootHash)
	if err1 != nil || err2 != nil || err3 != nil || index < 0 || !p.reaches(uint64(index), size, root, body) {
		return false
	}
	return verifyCheckpoint(key, logID, p.Checkpoint.Envelope, size, root)
}

// verifyNote checks a Rekor v2 entry's inclusion, at index, in the tree a
// checkpoint the log signed describes (verifyNoteCheckpoint). The proof's
// own index, tree size and root hash must agree with them.
func (p *inclusionProof) verifyNote(log sigstoreLog, index uint64, body []byte) bool {
	size, root, ok := verifyNoteCheckpoint(log, p.Checkpoint.Envelope)
	proofIndex, err := protoInt(p.LogIndex)
	if !ok || err != nil || proofIndex < 0 || uint64(proofIndex) != index || p.TreeSize != strconv.FormatUint(size, 10) ||
		p.RootHash != base64.StdEncoding.EncodeToString(root) {
		return false
	}
	return p.reaches(index, size, root, body)
}

// reaches reports whether the body's leaf hash, at index in a tree of size
// leaves, reaches root along the proof's audit path (RFC 6962).
func (p *inclusionProof) reaches(index, size uint64, root, body []byte) bool {
	if index >= size || len(root) != sha256.Size || len(p.Hashes) > 64 {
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
	return ok && bytes.Equal(computed, root)
}

// maxCheckpointBytes bounds a Rekor v2 checkpoint and its cosignatures.
const maxCheckpointBytes = 64 << 10

// verifyNoteCheckpoint verifies a Rekor v2 checkpoint, a signed note
// (C2SP signed-note and tlog-checkpoint) whose origin, and the name its log
// signs under, is the host of the log's URL in the trusted root, and returns
// its tree size and root hash. Every signature line must be well formed. A
// line with the log's name and key hash must verify under the log's key,
// and one must; lines by other keys, such as witnesses' cosignatures, are
// ignored.
func verifyNoteCheckpoint(log sigstoreLog, envelope string) (uint64, []byte, bool) {
	hint, ok := noteKeyHash(log.host, log.key)
	if !ok || !validNoteName(log.host) || len(envelope) > maxCheckpointBytes || !utf8.ValidString(envelope) ||
		strings.IndexFunc(envelope, func(r rune) bool { return r < 0x20 && r != '\n' }) >= 0 {
		return 0, nil, false
	}
	split := strings.LastIndex(envelope, "\n\n")
	if split < 0 {
		return 0, nil, false
	}
	text, signatures := envelope[:split+1], envelope[split+2:]
	if !strings.HasSuffix(signatures, "\n") {
		return 0, nil, false
	}
	lines := strings.Split(strings.TrimSuffix(signatures, "\n"), "\n")
	if len(lines) > 100 {
		return 0, nil, false
	}
	verified := false
	for _, line := range lines {
		rest, prefixed := strings.CutPrefix(line, "\u2014 ")
		name, encoded, _ := strings.Cut(rest, " ")
		signature, err := base64.StdEncoding.DecodeString(encoded)
		if !prefixed || err != nil || !validNoteName(name) || len(signature) < 5 {
			return 0, nil, false
		}
		if name != log.host || binary.BigEndian.Uint32(signature) != hint || verified {
			continue
		}
		if !verifyLogSignature(log.key, []byte(text), signature[4:]) {
			return 0, nil, false
		}
		verified = true
	}
	fields := strings.SplitN(text, "\n", 4)
	if !verified || len(fields) < 4 || fields[0] != log.host {
		return 0, nil, false
	}
	size, err1 := strconv.ParseUint(fields[1], 10, 64)
	root, err2 := base64.StdEncoding.DecodeString(fields[2])
	if err1 != nil || err2 != nil || len(root) != sha256.Size {
		return 0, nil, false
	}
	return size, root, true
}

// validNoteName reports whether a signed note's key name is well formed:
// nonempty UTF-8 without spaces or plus signs.
func validNoteName(name string) bool {
	return name != "" && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsSpace) < 0 && !strings.Contains(name, "+")
}

// noteKeyHash is the key hash a log's checkpoint signatures carry, as Rekor
// v2 derives it: for an Ed25519 key, from the log's name and key (C2SP
// signed-note); for an ECDSA key, from the SHA-256 of its public key.
func noteKeyHash(name string, key any) (uint32, bool) {
	switch k := key.(type) {
	case ed25519.PublicKey:
		sum := sha256.Sum256(append(append([]byte(name+"\n"), 0x01), k...))
		return binary.BigEndian.Uint32(sum[:]), true
	case *ecdsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return 0, false
		}
		sum := sha256.Sum256(der)
		return binary.BigEndian.Uint32(sum[:]), true
	}
	return 0, false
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
