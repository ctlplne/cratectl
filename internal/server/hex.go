// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hex"
	"ctlplne.dev/cratectl/internal/store"
)

// hexRepository serves a hosted Hex repository (ADR 0145) at
// /hex/REPO/: the customer-built registry's public_key, names, versions,
// packages/NAME and tarballs/NAME-VERSION.tar. mix reads it after
// `mix hex.repo add NAME URL --public-key public_key --auth-key TOKEN`.
func (s *Server) hexRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	kind, _, _, ok := hex.Kind(p)
	if repo.Mode == "proxy" {
		if kind, _, _, ok = hex.ProxyKind(p); ok {
			s.hexProxy(w, r, i, repo, p, kind)
			return
		}
	}
	if (repo.Mode != "hosted" && repo.Mode != "group") || !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if repo.Mode == "group" {
			a, owner, err := s.DB.HexGroupResource(ctx, i, repo.Name, p, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			if owner.Name == repo.Name {
				// The group's own signed index.
				s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner})
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		if kind == "package" || kind == "versions" || kind == "names" {
			if _, err := s.DB.HexResourceFor(ctx, i, repo.Name, p); err != nil {
				respondErr(w, err)
				return
			}
		}
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	case http.MethodPut:
		s.publishHex(w, r, i, repo.Name, p, kind)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish the registry's files with PUT and read them with GET.")
	}
}

func (s *Server) publishHex(w http.ResponseWriter, r *http.Request, i store.Identity, repo, p, kind string) {
	limit := int64(hex.MaxRegistryBytes)
	switch kind {
	case "tarball":
		limit = hex.MaxTarballBytes
	case "public_key":
		limit = hex.MaxPublicKey
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		fail(w, 413, "hex_budget", "Reduce the file within the upload limit.")
		return
	}
	m, status, code, message := s.hexResource(r.Context(), i, repo, p, kind, raw, "")
	if status != 0 {
		if status == 500 {
			respondErr(w, errors.New(message))
			return
		}
		fail(w, status, code, message)
		return
	}
	metadata, _ := json.Marshal(m)
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishHex(r.Context(), i, repo, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.HexMedia, Metadata: metadata}); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, 409, "hex_registry_inconsistent", err.Error())
			return
		}
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

// hexResource validates a Hex file's bytes and derives its metadata; for a
// signed file it verifies the signature with the repository's current
// public key. A nonzero status reports why it is refused.
func (s *Server) hexResource(ctx context.Context, i store.Identity, repo, p, kind string, raw []byte, declaredKey string) (store.HexResource, int, string, string) {
	m := store.HexResource{Kind: kind, Validated: true}
	_, name, version, _ := hex.Kind(p)
	switch kind {
	case "public_key":
		if _, err := crypt.HexPublicKey(raw); err != nil {
			return m, 400, "invalid_hex_resource", "Publish the registry's PEM RSA public key (public/public_key from mix hex.registry build)."
		}
	case "tarball":
		n, v, err := hex.InspectTarball(raw)
		if err != nil || n != name || v != version {
			return m, 400, "invalid_hex_resource", "Publish a mix hex.build tarball at tarballs/NAME-VERSION.tar matching its metadata."
		}
		m.Name, m.Version = n, v
	default:
		signed, err := hex.DecodeSigned(raw)
		if err != nil {
			return m, 400, "invalid_hex_resource", "Publish the signed registry file that mix hex.registry build wrote."
		}
		if declaredKey != "" {
			// A replica binds the file to the key its source verified it
			// with; it is served only while the replica holds that key.
			m.PublicKeySHA256 = declaredKey
		} else {
			keyArtifact, err := s.DB.HexPublicKeyArtifact(ctx, i, repo)
			if err != nil {
				return m, 409, "hex_public_key_required", "Publish public_key before signed registry files."
			}
			key, err := s.readBlob(ctx, i, keyArtifact)
			if err != nil {
				return m, 500, "", err.Error()
			}
			if err := crypt.VerifyHexSignature(key, signed.Payload, signed.Signature); err != nil {
				return m, 409, "hex_signature_invalid", "The file's signature does not verify with this repository's public_key; build it with the matching private key."
			}
			m.PublicKeySHA256 = keyArtifact.Digest
		}
		switch kind {
		case "package":
			pkg, err := hex.ParsePackage(signed.Payload)
			if err != nil || pkg.Name != name {
				return m, 400, "invalid_hex_resource", "The package resource is unreadable or names another package."
			}
			m.Name, m.Repository, m.Releases = pkg.Name, pkg.Repository, map[string]string{}
			for _, release := range pkg.Releases {
				m.Releases[release.Version] = release.OuterChecksum
			}
		case "versions":
			v, err := hex.ParseVersions(signed.Payload)
			if err != nil {
				return m, 400, "invalid_hex_resource", "The versions resource is unreadable."
			}
			m.Repository, m.Packages = v.Repository, v.Packages
		case "names":
			n, err := hex.ParseNames(signed.Payload)
			if err != nil {
				return m, 400, "invalid_hex_resource", "The names resource is unreadable."
			}
			m.Repository, m.Packages = n.Repository, map[string][]string{}
			for _, name := range n.Packages {
				m.Packages[name] = nil
			}
		}
	}
	return m, 0, "", ""
}

// replicationDeriveHex re-validates a replicated Hex file as a hosted
// publication would. Signed files keep the source's key binding: entries
// arrive in path order, before public_key, and the replica serves them only
// once it holds that key; mix verifies their signatures.
func (s *Server) replicationDeriveHex(ctx context.Context, i store.Identity, repo store.Repository, e *store.ReplicationEntry, object blob.Object) string {
	kind, _, _, ok := hex.Kind(e.Path)
	if !ok || object.Size > hex.MaxTarballBytes {
		return "upstream_metadata_invalid"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	raw, err := io.ReadAll(io.LimitReader(file, hex.MaxTarballBytes+1))
	file.Close()
	if err != nil {
		return "upstream_integrity_failure"
	}
	var declared store.HexResource
	if kind != "tarball" && kind != "public_key" && (json.Unmarshal(e.Metadata, &declared) != nil || len(declared.PublicKeySHA256) != 64) {
		return "upstream_metadata_invalid"
	}
	m, status, _, _ := s.hexResource(ctx, i, repo.Name, e.Path, kind, raw, declared.PublicKeySHA256)
	if status != 0 {
		return "upstream_metadata_invalid"
	}
	if e.Metadata, err = json.Marshal(m); err != nil {
		return "upstream_metadata_invalid"
	}
	e.MediaType = store.HexMedia
	return ""
}

// readBlob reads a small stored artifact's bytes.
func (s *Server) readBlob(ctx context.Context, i store.Identity, a store.Artifact) ([]byte, error) {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, hex.MaxPublicKey+1))
}
