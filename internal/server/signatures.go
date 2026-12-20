// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const sigstoreBundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// cosignSignaturePredicate is the predicate type cosign's image signatures
// carry; a legacy tag signature counts as one.
const cosignSignaturePredicate = "https://sigstore.dev/cosign/sign/v1"

// Legacy cosign signature and attestation manifests (cosign 1 and 2) under
// the sha256-DIGEST.sig and .att tags carry only these layer types and an
// image configuration.
var legacySignatureMedia = map[string]bool{"application/vnd.dev.cosign.simplesigning.v1+json": true, "application/vnd.dsse.envelope.v1+json": true}
var legacySignatureConfigs = map[string]bool{"application/vnd.oci.image.config.v1+json": true, "application/vnd.docker.container.image.v1+json": true}

// legacySignatureManifest reports whether a manifest's children are only
// legacy cosign signature or attestation layers and a configuration.
func legacySignatureManifest(descriptors map[string]store.OCIDescriptor) bool {
	signatures := 0
	for _, d := range descriptors {
		switch {
		case legacySignatureMedia[d.MediaType]:
			signatures++
		case !legacySignatureConfigs[d.MediaType]:
			return false
		}
	}
	return signatures > 0
}

// SignatureReport lists what verified, offline, for one image manifest under
// a repository's trusted keys.
type SignatureReport struct {
	Repository string           `json:"repository"`
	Image      string           `json:"image"`
	Digest     string           `json:"digest"`
	Verified   []VerifiedBundle `json:"verified"`
	Rejected   int              `json:"rejected"`
	Required   []string         `json:"required_predicates"`
	Missing    []string         `json:"missing_predicates"`
	Satisfied  bool             `json:"satisfied"`
}

// VerifiedBundle is one Sigstore bundle that verified: under the policy's
// key at KeyIndex, or (KeyIndex -1) under its certificate roots, with the
// certificate identity that matched.
type VerifiedBundle struct {
	Referrer      string `json:"referrer"`
	PredicateType string `json:"predicate_type"`
	KeyIndex      int    `json:"key_index"`
	Identity      string `json:"identity,omitempty"`
}

func (s *Server) artifactBytes(ctx context.Context, i store.Identity, repo, path string, limit int64) ([]byte, error) {
	a, err := s.DB.Artifact(ctx, i, repo, path)
	if err != nil {
		return nil, err
	}
	if a.Size > limit {
		return nil, store.ErrMetadataLimit
	}
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// verifySignatures reads the Sigstore bundles attached to an image manifest
// and verifies each against the policy's keys. Nothing is fetched from the
// network: verification uses only stored bytes and the configured keys.
func (s *Server) verifySignatures(ctx context.Context, i store.Identity, repo store.Repository, image, digest string) (SignatureReport, error) {
	policy := repo.Settings.SignaturePolicy
	report := SignatureReport{Repository: repo.Name, Image: image, Digest: digest, Verified: []VerifiedBundle{}, Required: []string{}, Missing: []string{}}
	if policy == nil {
		return report, nil
	}
	report.Required = policy.RequiredPredicates
	referrers, err := s.DB.OCIReferrers(ctx, i, repo.Name, image, digest, sigstoreBundleType, 64, 1<<20)
	if err != nil {
		return report, err
	}
	subject := strings.TrimPrefix(digest, "sha256:")
	for _, referrer := range referrers {
		raw, err := s.artifactBytes(ctx, i, repo.Name, image+"/manifests/"+referrer.Digest, 4<<20)
		var manifest struct {
			Subject *struct {
				Digest string `json:"digest"`
			} `json:"subject"`
			Layers []struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
				Size      int64  `json:"size"`
			} `json:"layers"`
		}
		if err != nil || json.Unmarshal(raw, &manifest) != nil || manifest.Subject == nil || manifest.Subject.Digest != digest {
			report.Rejected++
			continue
		}
		verified := false
		for _, layer := range manifest.Layers {
			if !strings.HasPrefix(layer.MediaType, "application/vnd.dev.sigstore.bundle") || layer.Size > crypt.MaxDSSEBytes {
				continue
			}
			bundle, err := s.artifactBytes(ctx, i, repo.Name, image+"/blobs/"+layer.Digest, crypt.MaxDSSEBytes)
			if err != nil {
				continue
			}
			statement, key, err := crypt.VerifyBundleStatement(bundle, policy.PublicKeys, subject)
			identity := ""
			if err != nil && len(policy.CertificateRoots) > 0 {
				// Private PKI: the bundle's certificate must chain to a trusted
				// root now, as no transparency log or timestamp is consulted.
				statement, identity, err = crypt.VerifyBundleCertificate(bundle, policy.CertificateRoots, policy.CertificateIdentities, subject, time.Now())
				key = -1
			}
			if err != nil {
				continue
			}
			verified = true
			report.Verified = append(report.Verified, VerifiedBundle{Referrer: referrer.Digest, PredicateType: statement.PredicateType, KeyIndex: key, Identity: identity})
		}
		if !verified {
			report.Rejected++
		}
	}
	// Legacy cosign signatures and attestations, under the sha256-DIGEST.sig
	// and .att tags, count as bundles do (cosign 1 and 2).
	signer := crypt.LegacySigner{Keys: policy.PublicKeys, Roots: policy.CertificateRoots, Identities: policy.CertificateIdentities, At: time.Now()}
	for _, suffix := range []string{".sig", ".att"} {
		tag := "sha256-" + subject + suffix
		tagged, _, err := s.DB.OCISelection(ctx, i, repo.Name, image, "manifests", tag)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return report, err
		}
		raw, err := s.artifactBytes(ctx, i, repo.Name, tagged.Path, 4<<20)
		var manifest struct {
			Layers []struct {
				MediaType   string            `json:"mediaType"`
				Digest      string            `json:"digest"`
				Size        int64             `json:"size"`
				Annotations map[string]string `json:"annotations"`
			} `json:"layers"`
		}
		if err != nil || json.Unmarshal(raw, &manifest) != nil {
			report.Rejected++
			continue
		}
		verified := false
		for _, layer := range manifest.Layers {
			certificate, chain := layer.Annotations["dev.sigstore.cosign/certificate"], layer.Annotations["dev.sigstore.cosign/chain"]
			switch {
			case suffix == ".sig" && layer.MediaType == "application/vnd.dev.cosign.simplesigning.v1+json" && layer.Size <= crypt.MaxSimpleSigningBytes:
				payload, err := s.artifactBytes(ctx, i, repo.Name, image+"/blobs/"+layer.Digest, crypt.MaxSimpleSigningBytes)
				if err != nil {
					continue
				}
				key, identity, err := crypt.VerifySimpleSigning(payload, layer.Annotations["dev.cosignproject.cosign/signature"], certificate, chain, signer, digest)
				if err != nil {
					continue
				}
				verified = true
				report.Verified = append(report.Verified, VerifiedBundle{Referrer: tag, PredicateType: cosignSignaturePredicate, KeyIndex: key, Identity: identity})
			case suffix == ".att" && layer.MediaType == "application/vnd.dsse.envelope.v1+json" && layer.Size <= crypt.MaxDSSEBytes:
				envelope, err := s.artifactBytes(ctx, i, repo.Name, image+"/blobs/"+layer.Digest, crypt.MaxDSSEBytes)
				if err != nil {
					continue
				}
				statement, key, identity, err := crypt.VerifyEnvelopeStatement(envelope, certificate, chain, signer, subject)
				if err != nil {
					continue
				}
				verified = true
				report.Verified = append(report.Verified, VerifiedBundle{Referrer: tag, PredicateType: statement.PredicateType, KeyIndex: key, Identity: identity})
			}
		}
		if !verified {
			report.Rejected++
		}
	}
	if len(policy.NotationCertificates) > 0 {
		notations, err := s.DB.OCIReferrers(ctx, i, repo.Name, image, digest, store.NotationSignaturePredicate, 64, 1<<20)
		if err != nil {
			return report, err
		}
		for _, referrer := range notations {
			raw, err := s.artifactBytes(ctx, i, repo.Name, image+"/manifests/"+referrer.Digest, 4<<20)
			var manifest struct {
				Layers []struct {
					MediaType string `json:"mediaType"`
					Digest    string `json:"digest"`
					Size      int64  `json:"size"`
				} `json:"layers"`
			}
			verified := false
			if err == nil && json.Unmarshal(raw, &manifest) == nil {
				for _, layer := range manifest.Layers {
					// Notary Project signatures are JWS or COSE envelopes.
					verify := map[string]func([]byte, []string, []string, []string) (string, error){"application/jose+json": crypt.VerifyNotationJWS, "application/cose": crypt.VerifyNotationCOSE}[layer.MediaType]
					if verify == nil || layer.Size > crypt.MaxDSSEBytes {
						continue
					}
					envelope, err := s.artifactBytes(ctx, i, repo.Name, image+"/blobs/"+layer.Digest, crypt.MaxDSSEBytes)
					if err != nil {
						continue
					}
					if target, err := verify(envelope, policy.NotationCertificates, policy.NotationCRLs, policy.NotationTimestampCertificates); err == nil && target == digest {
						verified = true
						report.Verified = append(report.Verified, VerifiedBundle{Referrer: referrer.Digest, PredicateType: store.NotationSignaturePredicate, KeyIndex: -1})
					}
				}
			}
			if !verified {
				report.Rejected++
			}
		}
	}
	for _, predicate := range policy.RequiredPredicates {
		if !slices.ContainsFunc(report.Verified, func(v VerifiedBundle) bool { return v.PredicateType == predicate }) {
			report.Missing = append(report.Missing, predicate)
		}
	}
	report.Satisfied = len(report.Missing) == 0
	return report, nil
}

// enforceSignaturePolicy decides whether an image manifest may be served.
// Referrer artifacts and legacy cosign signature and attestation manifests
// (signatures and attestations themselves) are always served so that
// clients can verify; image manifests need every required predicate
// verified.
func (s *Server) enforceSignaturePolicy(ctx context.Context, i store.Identity, repo store.Repository, image string, a store.Artifact) (SignatureReport, bool, error) {
	var metadata struct {
		Subject     json.RawMessage                `json:"oci_subject"`
		Descriptors map[string]store.OCIDescriptor `json:"oci_descriptors"`
	}
	if json.Unmarshal(a.Metadata, &metadata) == nil && (len(metadata.Subject) > 0 && string(metadata.Subject) != "null" || legacySignatureManifest(metadata.Descriptors)) {
		return SignatureReport{}, true, nil
	}
	report, err := s.verifySignatures(ctx, i, repo, image, "sha256:"+a.Digest)
	return report, err == nil && report.Satisfied, err
}

// signatureManagement serves PUT .../signature-policy and GET
// .../signatures?image=&digest=.
func (s *Server) signatureManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	name, action, ok := strings.Cut(rest, "/")
	if !ok || action != "signature-policy" && action != "signatures" || !store.Name.MatchString(name) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case action == "signature-policy" && r.Method == http.MethodPut:
		var body struct {
			Policy *store.SignaturePolicy `json:"policy"`
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
		if err != nil || !decodeManagement(data, &body) {
			fail(w, 400, "invalid_signature_policy", "Send {\"policy\": {\"public_keys\": [PEM], \"required_predicates\": [...]}} for OCI, {\"policy\": {\"swift_certificates\": [PEM], \"require_signed\": true}} for Swift, {\"policy\": {\"rubygems_certificates\": [PEM], \"require_signed\": true}} for RubyGems, or {\"policy\": null}.")
			return true
		}
		if err := s.DB.SetSignaturePolicy(r.Context(), i, name, body.Policy); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"repository": name, "enforced": body.Policy != nil})
	case action == "signatures" && r.Method == http.MethodGet:
		query := r.URL.Query()
		image, digest := query.Get("image"), query.Get("digest")
		if image == "" || !ValidPath(image) || !ociDigest.MatchString(digest) {
			fail(w, 400, "invalid_signature_query", "Name one image and a sha256 manifest digest.")
			return true
		}
		repo, err := s.DB.Repository(r.Context(), i, name)
		if err != nil {
			respondErr(w, err)
			return true
		}
		report, err := s.verifySignatures(r.Context(), i, repo, image, digest)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, report)
	default:
		fail(w, 405, "method_not_allowed", "Set the policy with PUT; read verification with GET.")
	}
	return true
}
