// SPDX-License-Identifier: BUSL-1.1
package server

// npm registry signatures and provenance through proxies (ADR 0163).
//
// A proxy keeps each version's registry signatures and attestations link in
// its source descriptor, so they are pinned with the integrity they cover.
// It serves its upstream's signing keys at -/npm/v1/keys and each version's
// attestations at -/npm/v1/attestations/NAME@VERSION, and stock npm
// (npm audit signatures) verifies both against the registry that signed
// them. cratectl binds attestations to the version's package URL and tarball
// digest before keeping them, and never signs: hosted packages carry no
// registry signature.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

const (
	maxNPMSignatures        = 16
	maxNPMKeys              = 16
	maxNPMKeysBytes         = 64 << 10
	maxNPMAttestations      = 16
	maxNPMAttestationsBytes = 2 << 20
	npmKeysRoute            = "-/npm/v1/keys"
	npmAttestationsRoute    = "-/npm/v1/attestations/"
)

// errNPMAttestationBinding reports attestations that name another package,
// version or tarball than the version they were listed for.
var errNPMAttestationBinding = errors.New("npm attestations are not bound to this version's tarball")

func npmText(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func npmBase64(s string, limit int) bool {
	if !npmText(s, limit) {
		return false
	}
	_, e := base64.StdEncoding.DecodeString(s)
	return e == nil
}

// npmSignatureFields validates a version's upstream registry signatures and
// attestations link and returns the fields a proxy keeps beside the pinned
// integrity. A registry signs "name@version:integrity" with its own
// integrity string, and attestations bind its sha512 digest, so both are
// kept only when cratectl serves exactly that integrity. Malformed fields
// fail the catalog; an attestations link outside the configured sources too.
func npmSignatureFields(repo store.Repository, dist map[string]any, integrity, canonical string) (map[string]any, error) {
	out := map[string]any{}
	exact := integrity != "" && integrity == canonical && strings.HasPrefix(canonical, "sha512-") && !strings.Contains(canonical, " ")
	if raw, ok := dist["signatures"]; ok && raw != nil {
		list, ok := raw.([]any)
		if !ok || len(list) > maxNPMSignatures {
			return nil, errUpstream
		}
		signatures := make([]any, 0, len(list))
		for _, entry := range list {
			fields, ok := entry.(map[string]any)
			keyid, _ := fields["keyid"].(string)
			sig, _ := fields["sig"].(string)
			if !ok || !npmText(keyid, 256) || !npmBase64(sig, 1024) {
				return nil, errUpstream
			}
			signatures = append(signatures, map[string]any{"keyid": keyid, "sig": sig})
		}
		if exact && len(signatures) > 0 {
			out["signatures"] = signatures
		}
	}
	if raw, ok := dist["attestations"]; ok && raw != nil {
		fields, ok := raw.(map[string]any)
		link, _ := fields["url"].(string)
		if !ok || link == "" || len(link) > 2048 {
			return nil, errUpstream
		}
		if _, e := downloadSource(repo, link); e != nil {
			return nil, e
		}
		attestations := map[string]any{"url": link}
		if value, present := fields["provenance"]; present && value != nil {
			provenance, ok := value.(map[string]any)
			predicate, _ := provenance["predicateType"].(string)
			if !ok || !npmText(predicate, 256) {
				return nil, errUpstream
			}
			attestations["provenance"] = map[string]any{"predicateType": predicate}
		}
		if exact {
			out["attestations"] = attestations
		}
	}
	return out, nil
}

// npmKeptSignatureFields returns the signature fields a descriptor's package
// metadata carries, as npmSignatureFields kept them.
func npmKeptSignatureFields(raw json.RawMessage) map[string]any {
	var pkg struct {
		Dist map[string]any `json:"dist"`
	}
	out := map[string]any{}
	if json.Unmarshal(raw, &pkg) != nil {
		return out
	}
	for _, field := range []string{"signatures", "attestations"} {
		if value, ok := pkg.Dist[field]; ok && value != nil {
			out[field] = value
		}
	}
	return out
}

// npmAttestationsLink returns the upstream attestations URL a descriptor
// recorded, or "".
func npmAttestationsLink(raw json.RawMessage) string {
	attestations, _ := npmKeptSignatureFields(raw)["attestations"].(map[string]any)
	link, _ := attestations["url"].(string)
	return link
}

type npmKey struct {
	Expires *string `json:"expires"`
	KeyID   string  `json:"keyid"`
	KeyType string  `json:"keytype"`
	Scheme  string  `json:"scheme"`
	Key     string  `json:"key"`
}

// parseNPMKeys validates an upstream's -/npm/v1/keys document. Clients
// decode and use the keys; cratectl checks only their shape.
func parseNPMKeys(data []byte) ([]npmKey, error) {
	var doc struct {
		Keys []npmKey `json:"keys"`
	}
	if len(data) > maxNPMKeysBytes || !decodeOne(data, &doc) || len(doc.Keys) == 0 || len(doc.Keys) > maxNPMKeys {
		return nil, errUpstream
	}
	seen := map[string]bool{}
	for _, key := range doc.Keys {
		if !npmText(key.KeyID, 256) || seen[key.KeyID] || !npmText(key.KeyType, 64) || !npmText(key.Scheme, 64) || !npmBase64(key.Key, 4096) {
			return nil, errUpstream
		}
		if key.Expires != nil {
			if _, e := time.Parse(time.RFC3339, *key.Expires); e != nil {
				return nil, errUpstream
			}
		}
		seen[key.KeyID] = true
	}
	return doc.Keys, nil
}

func decodeOne(data []byte, value any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(value) != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

// npmPackageURL is the package URL npm signs for name@version.
func npmPackageURL(name, version string) string {
	if strings.HasPrefix(name, "@") {
		name = "%40" + name[1:]
	}
	return "pkg:npm/" + name + "@" + version
}

// parseNPMAttestations validates an upstream attestations document for one
// version and returns the document a proxy keeps: each attestation's
// predicate type and Sigstore bundle, unchanged. Every bundle's in-toto
// statement must name this version's package URL and the sha512 digest of
// its pinned integrity; clients verify the signatures.
func parseNPMAttestations(data []byte, name, version, integrity string) ([]byte, error) {
	digest, ok := strings.CutPrefix(integrity, "sha512-")
	raw, e := base64.StdEncoding.DecodeString(digest)
	if !ok || e != nil || len(raw) != 64 {
		return nil, errNPMAttestationBinding
	}
	expected := hex.EncodeToString(raw)
	var doc struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if len(data) > maxNPMAttestationsBytes || !decodeOne(data, &doc) || len(doc.Attestations) == 0 || len(doc.Attestations) > maxNPMAttestations {
		return nil, errUpstream
	}
	kept := make([]map[string]any, 0, len(doc.Attestations))
	for _, attestation := range doc.Attestations {
		var bundle struct {
			MediaType string `json:"mediaType"`
			Envelope  struct {
				Payload     string `json:"payload"`
				PayloadType string `json:"payloadType"`
				Signatures  []struct {
					Sig string `json:"sig"`
				} `json:"signatures"`
			} `json:"dsseEnvelope"`
			Material json.RawMessage `json:"verificationMaterial"`
		}
		if !npmText(attestation.PredicateType, 256) || json.Unmarshal(attestation.Bundle, &bundle) != nil || !npmText(bundle.MediaType, 256) ||
			bundle.Envelope.PayloadType != "application/vnd.in-toto+json" || len(bundle.Envelope.Signatures) == 0 || len(bundle.Material) == 0 {
			return nil, errUpstream
		}
		payload, e := base64.StdEncoding.DecodeString(bundle.Envelope.Payload)
		var statement struct {
			PredicateType string `json:"predicateType"`
			Subject       []struct {
				Name   string            `json:"name"`
				Digest map[string]string `json:"digest"`
			} `json:"subject"`
		}
		if e != nil || json.Unmarshal(payload, &statement) != nil {
			return nil, errUpstream
		}
		if statement.PredicateType != attestation.PredicateType || len(statement.Subject) == 0 ||
			statement.Subject[0].Name != npmPackageURL(name, version) || statement.Subject[0].Digest["sha512"] != expected {
			return nil, errNPMAttestationBinding
		}
		kept = append(kept, map[string]any{"predicateType": attestation.PredicateType, "bundle": attestation.Bundle})
	}
	return json.Marshal(map[string]any{"attestations": kept})
}

// npmAttestationsURL is where this repository serves a version's
// attestations. npm resolves the link's path against the registry URL, so
// it carries the repository's path; a scoped name keeps its slash escaped.
func (s *Server) npmAttestationsURL(repo, name, version string) string {
	return s.url("/npm/" + repo + "/" + npmAttestationsRoute + strings.Replace(name, "/", "%2f", 1) + "@" + version)
}

// npmKeys serves the signing keys of every proxy source of a repository, as
// one -/npm/v1/keys document. A repository without proxy sources, or whose
// sources publish none, has no keys: npm then audits no registry signatures.
func (s *Server) npmKeys(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	ctx := r.Context()
	repositories, e := s.DB.NPMRepositories(ctx, i, repo.Name, "")
	if e != nil {
		respondErr(w, e)
		return
	}
	keys := []npmKey{}
	seen := map[string]bool{}
	for _, source := range repositories {
		if source.Mode != "proxy" {
			continue
		}
		resolved, e := s.resolveProxy(ctx, i, source, store.NPMKeysPath, forceRefresh(r))
		if errors.Is(e, store.ErrNotFound) {
			continue
		}
		if e != nil {
			respondErr(w, e)
			return
		}
		published, e := parseNPMKeys(resolved.artifact.Metadata)
		if e != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		for _, key := range published {
			if !seen[key.KeyID] && len(keys) < maxNPMKeys {
				seen[key.KeyID] = true
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		fail(w, 404, "npm_keys_unavailable", "No source of this repository publishes registry signing keys. cratectl does not sign hosted packages.")
		return
	}
	encoded, _ := json.Marshal(map[string]any{"keys": keys})
	serveNPMDocument(w, r, encoded)
}

// npmAttestations serves one version's attestations from the proxy source
// that provides the version, if its descriptor lists them. A version this
// repository hides, such as one awaiting review, has none.
func (s *Server) npmAttestations(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, rest string) {
	if unescaped, e := url.PathUnescape(rest); e == nil {
		rest = unescaped
	}
	marker := strings.LastIndex(rest, "@")
	if marker <= 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	name, version := rest[:marker], rest[marker+1:]
	if !npmName.MatchString(name) || len(name) > 214 || !validNPMVersion(version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx := r.Context()
	members, e := s.npmMembers(ctx, i, repo, name, forceRefresh(r))
	if e != nil {
		respondErr(w, e)
		return
	}
	versions, _ := store.MergeNPMMembers(members)
	selected, ok := versions[version]
	if !ok || selected.Version.Blocked || selected.Source.Mode != "proxy" || npmAttestationsLink(selected.Version.Package) == "" {
		respondErr(w, store.ErrNotFound)
		return
	}
	var source store.Repository
	for _, member := range members {
		if member.Repository.Name == selected.Source.Name {
			source = member.Repository
		}
	}
	if source.Name == "" {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, e := s.resolveProxy(ctx, i, source, store.NPMAttestationsPath(name, selected.Version.Key), forceRefresh(r))
	if e != nil {
		respondErr(w, e)
		return
	}
	serveNPMDocument(w, r, resolved.artifact.Metadata)
}

func serveNPMDocument(w http.ResponseWriter, r *http.Request, encoded []byte) {
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(encoded)+`"`)
	w.Header().Set("Content-Type", "application/json")
	http.ServeContent(w, r, "document.json", time.Time{}, bytes.NewReader(encoded))
}

// npmSignedByPinnedKeys reports whether a version's kept registry signatures
// include one by a pinned key and every signature by a pinned key verifies
// over "name@version:integrity". Signatures by keys not pinned are ignored.
func npmSignedByPinnedKeys(keys []store.NPMSignatureKey, name, version, integrity string, kept any) bool {
	signatures, _ := kept.([]any)
	verified := false
	for _, entry := range signatures {
		signature, _ := entry.(map[string]any)
		keyid, _ := signature["keyid"].(string)
		sig, _ := signature["sig"].(string)
		for _, key := range keys {
			if key.KeyID != keyid {
				continue
			}
			if !crypt.VerifyNPMRegistrySignature(name, version, integrity, sig, key.Key) {
				return false
			}
			verified = true
		}
	}
	return verified
}

// npmProvenancePredicates are the SLSA provenance predicate types a
// provenance policy reads.
var npmProvenancePredicates = []string{"https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2"}

// npmProvenance fetches a version's attestations from its upstream, binds
// each to the version's package URL and tarball digest, and verifies its
// SLSA provenance's Sigstore bundle against the policy's trusted root for
// an accepted publisher (ADR 0175).
func (s *Server) npmProvenance(ctx context.Context, i store.Identity, repo store.Repository, source store.NPMSource, policy *store.NPMProvenancePolicy) (crypt.SigstoreSignature, error) {
	var signer crypt.SigstoreSignature
	root, err := crypt.ParseSigstoreTrustedRoot([]byte(policy.TrustedRoot))
	if err != nil {
		return signer, err
	}
	link := npmAttestationsLink(source.Package)
	if link == "" {
		return signer, errUpstream
	}
	config, err := downloadSource(repo, link)
	if err != nil {
		return signer, err
	}
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return signer, err
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return signer, err
	}
	defer endpoint.Close()
	response, err := endpoint.GetURL(ctx, link, http.Header{})
	if err != nil {
		return signer, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxNPMAttestationsBytes+1))
	if err != nil || response.StatusCode != http.StatusOK || len(data) > maxNPMAttestationsBytes {
		return signer, errUpstream
	}
	bound, err := parseNPMAttestations(data, source.Name, source.Version, source.Integrity)
	if err != nil {
		return signer, err
	}
	var kept struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if json.Unmarshal(bound, &kept) != nil {
		return signer, errUpstream
	}
	for _, a := range kept.Attestations {
		if !slices.Contains(npmProvenancePredicates, a.PredicateType) {
			continue
		}
		if signer, err = crypt.VerifySigstoreBundle(root, a.Bundle, policy.Identities); err == nil {
			return signer, nil
		}
	}
	return signer, crypt.ErrSigstoreBundle
}
