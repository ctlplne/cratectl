// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"ctlplne.dev/cratectl/internal/agentplugins"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"ctlplne.dev/cratectl/internal/conda"
	"ctlplne.dev/cratectl/internal/cran"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"ctlplne.dev/cratectl/internal/vsix"
	"github.com/jackc/pgx/v5"
)

func nativeGenerationAdmitted(state Retrieval, admissions []NativeAdmission, stale bool) bool {
	return slices.ContainsFunc(admissions, func(a NativeAdmission) bool {
		return a.Repository == state.Repository && a.Path == state.Path && a.Generation == state.Generation && a.Stale == stale
	})
}

// confirmedDuringRequest reports whether a request may rest on what a source last
// said about a path. That is so while the answer is fresh, and also when this
// request saw the source confirm it, even if others have asked again since: a
// source that forbids caching is asked once for every request, and clients send
// many at a time. The caller compares the digest, so that an answer that has
// changed in the meantime is never mixed with the confirmed one.
func confirmedDuringRequest(state Retrieval, admissions []NativeAdmission) bool {
	if state.State == "ready" && state.Fresh() {
		return true
	}
	return (state.State == "ready" || state.State == "fetching") && slices.ContainsFunc(admissions, func(a NativeAdmission) bool {
		return a.Repository == state.Repository && a.Path == state.Path && a.Generation <= state.Generation && !a.Stale
	})
}

var errNativeSearchCatalog = errors.New("native search has no current catalog authority")

// SearchSourceUnavailable reports that a group serves nothing through a member.
func SearchSourceUnavailable(err error) bool { return nativeSearchSourceUnavailable(err) }

func nativeSearchSourceUnavailable(err error) bool {
	return errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrRepositorySuspended) || errors.Is(err, ErrRepositoryRemoved)
}

func nativeCatalogRetrieval(ctx context.Context, tx pgx.Tx, repo, path string) (Retrieval, error) {
	var state Retrieval
	err := scanRetrieval(tx.QueryRow(ctx, `SELECT `+retrievalColumns+` FROM cratectl.retrievals WHERE repository=$1 AND path=$2`, repo, path), &state)
	return state, err
}

// A current catalog or a current negative result can authorize cached search.
// An unknown or expired catalog cannot establish authority for a lower member.
func nativeSearchCatalogs(ctx context.Context, tx pgx.Tx, members []Repository, path string) (map[string]Retrieval, error) {
	known := map[string]Retrieval{}
	for _, member := range members {
		if member.Mode != "proxy" {
			continue
		}
		state, err := nativeCatalogRetrieval(ctx, tx, member.Name, path)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNativeSearchCatalog
		}
		if err != nil {
			return nil, err
		}
		current := (state.State == "ready" || state.State == "negative") && state.Fresh()
		stale := state.State == "failed" && member.Settings.Cache.StaleSeconds > 0 && state.StalePermitted()
		if state.SourceRevision != member.SourceRevision || (!current && !stale) {
			return nil, errNativeSearchCatalog
		}
		known[member.Name] = state
	}
	return known, nil
}

// NativeSource is an immutable, format-scoped binding. A catalog transaction
// commits its descriptors and current reference under the same retrieval fence.
type NativeSource struct {
	Key        string          `json:"key"`
	Format     string          `json:"format"`
	Name       string          `json:"name"`
	Coordinate string          `json:"coordinate"`
	Version    string          `json:"version"`
	URL        string          `json:"url"`
	Integrity  string          `json:"integrity"`
	Metadata   json.RawMessage `json:"metadata"`
	// Published is the upstream's publication time of the version, when
	// its catalog states one. It is not part of the source's identity, so it
	// never changes the source's key.
	Published *time.Time `json:"-"`
	// Provenance is where the index serves the version's provenance (PEP
	// 740), outside the source's identity too.
	Provenance string `json:"-"`
}
type NativeCatalogPublication struct {
	Name    string
	Entries map[string]string
	Sources []NativeSource
}

func nativeSource(ctx context.Context, tx pgx.Tx, repo, key, format string) (NativeSource, error) {
	var source NativeSource
	e := tx.QueryRow(ctx, `SELECT s.key,s.format,s.package,s.coordinate,s.version,s.url,s.integrity,s.metadata,s.published_at,COALESCE(s.provenance_url,'') FROM cratectl.native_sources s JOIN cratectl.repositories r ON (r.tenant,r.name,r.source_revision)=(s.tenant,s.repository,s.source_revision) WHERE s.repository=$1 AND s.key=$2 AND s.format=$3`, repo, key, format).Scan(&source.Key, &source.Format, &source.Name, &source.Coordinate, &source.Version, &source.URL, &source.Integrity, &source.Metadata, &source.Published, &source.Provenance)
	if errors.Is(e, pgx.ErrNoRows) {
		var exists bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.native_sources WHERE repository=$1 AND key=$2 AND format=$3)`, repo, key, format).Scan(&exists); e != nil {
			return source, e
		}
		if exists {
			return source, ErrSourceChanged
		}
		e = ErrNotFound
	}
	return source, e
}
func (s *Store) NativeSource(ctx context.Context, i Identity, repo, key, format string, expected ...int64) (NativeSource, error) {
	var source NativeSource
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, e := repositoryInTx(ctx, tx, i, repo, "read")
		if e != nil {
			return e
		}
		if r.Format != format || r.Mode != "proxy" {
			return ErrConflict
		}
		if len(expected) > 0 && r.SourceRevision != expected[0] {
			return ErrSourceChanged
		}
		source, e = nativeSource(ctx, tx, repo, key, format)
		return e
	})
	return source, e
}
func nativeCatalogArtifact(ctx context.Context, tx pgx.Tx, i Identity, repo, name, format, media string) (Artifact, error) {
	r, e := repositoryInTx(ctx, tx, i, repo, "read")
	if e != nil {
		return Artifact{}, e
	}
	if r.Format != format || r.Mode != "proxy" {
		return Artifact{}, ErrConflict
	}
	budget := repositoryReadBudget(r)
	if format == "cargo" {
		budget.sqlMetadataBytes = 32 << 20
	} else if format == "nuget" {
		budget.sqlMetadataBytes = NuGetRegistrationLimit
	} else if format == VSIXFormat {
		budget.sqlMetadataBytes = vsix.MaxCatalogBytes
	} else if format == JetBrainsFormat {
		budget.sqlMetadataBytes = jetbrains.MaxCatalogBytes
	} else if format == AgentPluginsFormat {
		budget.sqlMetadataBytes = agentplugins.MaxCatalogBytes
	} else if format == HelmFormat {
		budget.sqlMetadataBytes = helmProxyCatalogLimit
	} else if format == PubFormat {
		budget.sqlMetadataBytes = pubProxyCatalogLimit
	} else if format == RubyGemsFormat {
		budget.sqlMetadataBytes = rubyGemsProxyCatalogLimit
	} else if format == ConanFormat {
		budget.sqlMetadataBytes = conanProxyCatalogLimit
	} else if format == TerraformFormat {
		budget.sqlMetadataBytes = terraformProxyCatalogLimit
	} else if format == SwiftFormat {
		budget.sqlMetadataBytes = swiftProxyCatalogLimit
	} else if format == LuaRocksFormat {
		budget.sqlMetadataBytes = luaRocksProxyCatalogLimit
	} else if format == AnsibleFormat {
		budget.sqlMetadataBytes = ansibleProxyCatalogLimit
	} else if format == "cran" || format == "conda" {
		if format == "cran" {
			budget.sqlMetadataBytes = cran.MaxCatalogBytes
		} else {
			budget.sqlMetadataBytes = conda.MaxRepodataBytes
		}
	}
	a, e := readArtifact(ctx, tx, repo, format+"-catalog/"+name, false, budget)
	if e == nil && a.MediaType != media {
		return a, ErrConflict
	}
	return a, e
}
func (s *Store) NativeCatalogArtifact(ctx context.Context, i Identity, repo, name, format, media string) (Artifact, error) {
	var a Artifact
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var e error
		a, e = nativeCatalogArtifact(ctx, tx, i, repo, name, format, media)
		return e
	})
	return a, e
}
func nativeRepositories(ctx context.Context, tx pgx.Tx, i Identity, repo, name, format string) (Repository, []Repository, error) {
	r, e := repositoryInTx(ctx, tx, i, repo, "read")
	if e != nil {
		return r, nil, e
	}
	if r.Format != format {
		return r, nil, ErrConflict
	}
	out := []Repository{}
	for _, member := range MembersForPath(r, name+"/") {
		m, e := repositoryInTx(ctx, tx, i, member, "read")
		if e != nil {
			return r, nil, e
		}
		if m.Format != format || (r.Mode == "group" && m.Mode == "group") {
			return r, nil, ErrConflict
		}
		out = append(out, m)
	}
	out, e = withoutProxiesOfHostedName(ctx, tx, r, out, hostedName(format, name))
	return r, out, e
}
func (s *Store) NativeRepositories(ctx context.Context, i Identity, repo, name, format string) ([]Repository, error) {
	var out []Repository
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		_, members, e := nativeRepositories(ctx, tx, i, repo, name, format)
		out = members
		return e
	})
	return out, e
}
