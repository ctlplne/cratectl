// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"github.com/jackc/pgx/v5"
	"golang.org/x/mod/modfile"
)

// GoModFile describes the go.mod of a version that this proxy has not stored
// (ADR 0250). The go command reads it for every version in a module graph, and
// most of those it never downloads. It is a document of the source, like its
// version list: it publishes no version and approves none.
type GoModFile struct {
	Profile string `json:"go_mod_file_profile"`
	Module  string `json:"module"`
	Version string `json:"version"`
	Hash    string `json:"go_mod_h1"`
	Digest  string `json:"go_mod_sha256"`
	Bytes   int64  `json:"go_mod_bytes"`
	// KeyDigest names the checksum database that confirmed the hash.
	KeyDigest string `json:"checksum_key_digest"`
}

const (
	GoModFileProfile = "go-mod-file-v1"
	GoModFileMedia   = "application/vnd.cratectl.go-mod"
	goModFilePrefix  = "go-mod/"
)

// ErrGoModFile means that the version itself must be read instead.
var ErrGoModFile = errors.New("this go.mod is served with its version only")

func GoModFilePath(c gomodule.Coordinate) string {
	if prefix := c.Prefix(); prefix != "" {
		return goModFilePrefix + prefix + ".mod"
	}
	return ""
}

func ParseGoModFilePath(p string) (gomodule.Coordinate, bool) {
	rest, ok := strings.CutPrefix(p, goModFilePrefix)
	if !ok {
		return gomodule.Coordinate{}, false
	}
	request, err := gomodule.ParseRequest(rest)
	return request.Coordinate, err == nil && request.Operation == "mod" && GoModFilePath(request.Coordinate) == p
}

func NewGoModFile(c gomodule.Coordinate, data []byte, keyDigest string) (GoModFile, error) {
	if len(data) == 0 || len(data) > gomodule.MaxGoMod {
		return GoModFile{}, ErrGoModuleUnvalidated
	}
	parsed, err := modfile.ParseLax("go.mod", data, nil)
	if err != nil || parsed.Module == nil || parsed.Module.Mod.Path != c.Module {
		return GoModFile{}, ErrGoModuleUnvalidated
	}
	hash, err := crypt.GoModHash(data)
	if err != nil {
		return GoModFile{}, err
	}
	return GoModFile{Profile: GoModFileProfile, Module: c.Module, Version: c.Version, Hash: hash, Digest: crypt.Digest(data), Bytes: int64(len(data)), KeyDigest: keyDigest}, nil
}

func validateGoModFileArtifact(repo Repository, a Artifact) error {
	c, ok := ParseGoModFilePath(a.Path)
	d := json.NewDecoder(bytes.NewReader(a.Metadata))
	d.DisallowUnknownFields()
	var file GoModFile
	if !ok || len(a.Metadata) > MaxGoModuleLatestMetadata || d.Decode(&file) != nil || d.More() {
		return ErrGoModuleUnvalidated
	}
	authority := repo.Settings.GoChecksumAuthority
	if repo.Format != "go" || repo.Mode != "proxy" || authority == nil {
		return ErrGoModuleUnvalidated
	}
	trust, err := crypt.ParseGoSumDBCheckpoint(authority.VerifierKey, authority.InitialCheckpoint)
	if err != nil || file.KeyDigest != trust.KeyDigest || file.Profile != GoModFileProfile || file.Module != c.Module || file.Version != c.Version ||
		len(file.Hash) != 47 || file.Digest != a.Digest || file.Bytes != a.Size || a.Size < 1 || a.Size > gomodule.MaxGoMod || a.MediaType != GoModFileMedia {
		return ErrGoModuleUnvalidated
	}
	return nil
}

func validateGoModFileRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if lease.Repository != repo.Name || result.Status != 200 || result.Failure != "" || result.Object == nil || result.GoModule != nil || result.GoCatalog != nil || result.GoLatest != nil ||
		result.OCI != nil || result.NativeCatalog != nil || result.NPMCatalog != nil || len(result.NPMSources) != 0 || result.ETag != "" || result.Modified != "" ||
		result.FreshSeconds < 0 || result.FreshSeconds > 86400 || result.StaleSeconds < 0 || result.StaleSeconds > 604800 {
		return ErrGoModuleUnvalidated
	}
	canonical, err := json.Marshal(result.GoMod)
	if err != nil || !bytes.Equal(canonical, result.Metadata) {
		return ErrGoModuleUnvalidated
	}
	if err := validateGoModFileArtifact(repo, Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata}); err != nil {
		return err
	}
	return goChecksumRepositoryUsable(ctx, tx, repo)
}

// goVersionStored reports whether a repository holds, retired or purged any
// file of a version. Then only the version's own rules decide about its go.mod.
func goVersionStored(ctx context.Context, tx pgx.Tx, repo string, c gomodule.Coordinate) (bool, error) {
	var stored bool
	paths := []string{c.Prefix() + ".zip", c.Prefix() + ".mod", c.Prefix() + ".info"}
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=ANY($2::text[])) OR EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle WHERE repository=$1 AND path=ANY($2::text[]) AND deleted)`, repo, paths).Scan(&stored)
	return stored, err
}

// goModFileAllowed says why a repository cannot answer with a go.mod alone.
func goModFileAllowed(ctx context.Context, tx pgx.Tx, repo Repository, c gomodule.Coordinate) error {
	if repo.Format != "go" {
		return ErrConflict
	}
	if repo.Mode == "proxy" && (repo.RequireReview || repo.Settings.GoChecksumAuthority == nil) {
		return ErrGoModFile
	}
	stored, err := goVersionStored(ctx, tx, repo.Name, c)
	if err == nil && stored {
		err = ErrGoModFile
	}
	return err
}

// GoModFileSource checks that a member may be asked for a go.mod alone.
func (s *Store) GoModFileSource(ctx context.Context, i Identity, repo string, c gomodule.Coordinate) (Repository, error) {
	var r Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		if r, err = repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		return goModFileAllowed(ctx, tx, r, c)
	})
	return r, err
}

// GoModFileArtifact reads a cached go.mod under the current grants, source,
// policy and cache state.
func (s *Store) GoModFileArtifact(ctx context.Context, i Identity, repo, p string, revision int64, admissions ...NativeAdmission) (Artifact, error) {
	c, ok := ParseGoModFilePath(p)
	if !ok || revision < 0 || len(admissions) > 1 {
		return Artifact{}, ErrGoModuleUnvalidated
	}
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.SourceRevision != revision {
			return ErrSourceChanged
		}
		a, err = goModFileInTx(ctx, tx, r, c, admissions)
		return err
	})
	if err != nil {
		return Artifact{}, err
	}
	return a, nil
}

func goModFileInTx(ctx context.Context, tx pgx.Tx, r Repository, c gomodule.Coordinate, admissions []NativeAdmission) (Artifact, error) {
	if err := goModFileAllowed(ctx, tx, r, c); err != nil {
		return Artifact{}, err
	}
	if err := goChecksumRepositoryUsable(ctx, tx, r); err != nil {
		return Artifact{}, err
	}
	b := repositoryReadBudget(r)
	b.sqlMetadataBytes = MaxGoModuleLatestMetadata
	b.cacheRepository, b.admissions = r.Name, admissions
	a, err := readArtifact(ctx, tx, r.Name, GoModFilePath(c), false, b)
	if errors.Is(err, ErrOCICacheExpired) || errors.Is(err, ErrOCICache) {
		err = ErrGoModuleCacheExpired
	}
	if err != nil {
		return Artifact{}, err
	}
	return a, validateGoModFileArtifact(r, a)
}

// GoModFileSelection checks, after the bytes were read and before they are
// served, that this go.mod is still the endpoint's answer: every earlier member
// still lacks the version, and none has stored it since.
func (s *Store) GoModFileSelection(ctx context.Context, i Identity, endpoint string, revision int64, source string, sourceRevision int64, c gomodule.Coordinate, admissions ...NativeAdmission) (Artifact, error) {
	if len(admissions) > 64 || c.Prefix() == "" {
		return Artifact{}, ErrMetadataLimit
	}
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		target, err := repositoryInTx(ctx, tx, i, endpoint, "read")
		if err != nil {
			return err
		}
		if target.SourceRevision != revision {
			return ErrSourceChanged
		}
		members := []string{endpoint}
		if target.Mode == "group" {
			if target.RequireReview {
				return ErrGoModFile
			}
			if members, err = groupPathMembers(ctx, tx, i, target, c.Prefix()+".mod"); err != nil {
				return err
			}
		}
		for _, name := range members {
			r, err := repositoryInTx(ctx, tx, i, name, "read")
			if err != nil {
				return err
			}
			own := []NativeAdmission{}
			for _, admission := range admissions {
				if admission.Repository == name && admission.Path == GoModFilePath(c) {
					own = append(own, admission)
				}
			}
			if name == source {
				if r.SourceRevision != sourceRevision {
					return ErrSourceChanged
				}
				a, err = goModFileInTx(ctx, tx, r, c, own)
				return err
			}
			if err := goModFileAllowed(ctx, tx, r, c); err != nil {
				return err
			}
			if r.Mode == "hosted" {
				continue
			}
			var state Retrieval
			err = scanRetrieval(tx.QueryRow(ctx, `SELECT `+retrievalColumns+` FROM cratectl.retrievals WHERE repository=$1 AND path=$2`, name, GoModFilePath(c)), &state)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err != nil || state.SourceRevision != r.SourceRevision || !goModuleNegativeAdmitted(state, own) {
				return ErrGoModuleCacheExpired
			}
		}
		return ErrConflict
	})
	if err != nil {
		return Artifact{}, err
	}
	return a, nil
}
