// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"ctlplne.dev/cratectl/internal/nuget"
	"github.com/jackc/pgx/v5"
)

const (
	NuGetRegistrationMedia = "application/vnd.cratectl.nuget-registration+json"
	NuGetRegistrationLimit = 16 << 20
)

func NuGetRegistrationPath(id string) string { return NuGetProxyCatalogPath("registration/" + id) }

// NuGetRegistrationIndex contains only the remote's descriptive fields.
// Visibility, local package metadata and serving URLs are request-specific.
type NuGetRegistrationIndex struct {
	ID        string                         `json:"id"`
	Authority string                         `json:"source_authority"`
	Entries   map[string]nuget.RemoteCatalog `json:"entries"`
}

func decodeNuGetRegistration(data []byte, id, authority string, limit int, byteLimit int64) (NuGetRegistrationIndex, error) {
	var index NuGetRegistrationIndex
	if int64(len(data)) > byteLimit || json.Unmarshal(data, &index) != nil || index.ID != id || index.Authority != authority || index.Entries == nil || len(index.Entries) > limit {
		return index, ErrNuGetUnvalidated
	}
	for key, entry := range index.Entries {
		if !entry.ValidFor(id, key) {
			return index, ErrNuGetUnvalidated
		}
	}
	return index, nil
}

type NuGetRegistrationView struct {
	Versions []string
	Stored   map[string]Artifact
	Remote   map[string]nuget.RemoteCatalog
}

// NuGetProxyRegistration first determines whether remote descriptions are
// needed. After a fill, repeat the entire selection in one read snapshot.
// A new owner, policy change or superseded generation must take effect even
// when it raced a slow registration page.
func (s *Store) NuGetProxyRegistration(ctx context.Context, i Identity, root, proxy Repository, id, version string,
	limit int, byteLimit int64, admissions []NativeAdmission, remote bool) (NuGetRegistrationView, error) {
	var view NuGetRegistrationView
	if key, err := nuget.IDKey(id); err != nil || key != id || limit < 1 || byteLimit < 1 {
		return view, ErrMetadataLimit
	}
	limit = min(limit, 10000, nuget.MaxOrderedVersions)
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var selected nugetGroupSelection
		if root.Mode == "group" {
			var err error
			selected, err = nugetGroupSource(ctx, tx, i, root.Name, id, root.SourceRevision, limit, byteLimit, nil, admissions)
			var refresh *NuGetGroupRefresh
			if errors.As(err, &refresh) {
				return ErrBusy
			}
			if err != nil {
				return err
			}
		} else {
			r, err := repositoryInTx(ctx, tx, i, root.Name, "read")
			if err != nil {
				return err
			}
			if r.Format != "nuget" || r.Mode != "proxy" || r.SourceRevision != root.SourceRevision || r.NuGetPackageBase() == nil {
				return ErrSourceChanged
			}
			a, err := nugetAdmittedCatalog(ctx, tx, i, r, id, NuGetProxyCatalogMedia, admissions)
			if err != nil {
				return err
			}
			selected.source, selected.review = r, r.RequireReview
			selected.catalog, err = decodeNuGetProxyCatalog(ctx, a.Metadata, id, r.NuGetPackageBase().URL, limit, min(byteLimit, 8<<20))
			if err != nil {
				return err
			}
		}
		r := selected.source
		if r.Name != proxy.Name || r.SourceRevision != proxy.SourceRevision || r.Mode != "proxy" || r.Settings.NuGetRegistration == nil {
			return ErrSourceChanged
		}
		versions, err := nugetProxyVersionsInTx(ctx, tx, i, r, selected.catalog, selected.review, selected.groupReview)
		if err != nil {
			return err
		}
		if len(versions) == 0 || version != "" && !slices.Contains(versions, version) {
			return ErrNotFound
		}
		if version != "" {
			versions = []string{version}
		}
		view.Versions = versions
		view.Stored = map[string]Artifact{}
		rows, err := tx.Query(ctx, `SELECT requested.version FROM unnest($1::text[]) AS requested(version)
JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($2,$3,'nuget-packages/'||$4||'/'||requested.version||'.nupkg',$5)
WHERE cached.state='ready' AND cached.fresh_until>clock_timestamp()`, versions, i.Tenant, r.Name, id, r.SourceRevision)
		if err != nil {
			return err
		}
		stored, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, version := range stored {
			a, err := nugetArchiveInTx(ctx, tx, r, NuGetPath(id, version), selected.review, nil)
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSourceChanged) {
				continue
			}
			if err != nil {
				return err
			}
			if byteLimit -= int64(len(a.Metadata)) + 512; byteLimit < 0 {
				return ErrMetadataLimit
			}
			view.Stored[version] = a
		}

		if !remote || len(view.Stored) == len(versions) {
			return nil
		}
		a, err := nugetAdmittedCatalog(ctx, tx, i, r, "registration/"+id, NuGetRegistrationMedia, admissions)
		if err != nil {
			return err
		}
		index, err := decodeNuGetRegistration(a.Metadata, id, r.Settings.NuGetRegistration.URL, limit, min(byteLimit, NuGetRegistrationLimit))
		if err != nil {
			return err
		}
		view.Remote = index.Entries
		return nil
	})
	return view, err
}

func nugetAdmittedCatalog(ctx context.Context, tx pgx.Tx, i Identity, r Repository, name, media string, admissions []NativeAdmission) (Artifact, error) {
	state, err := nativeCatalogRetrieval(ctx, tx, r.Name, NuGetProxyCatalogPath(name))
	if err != nil {
		return Artifact{}, err
	}
	if state.SourceRevision != r.SourceRevision || state.State != "ready" || !nativeGenerationAdmitted(state, admissions, false) {
		return Artifact{}, ErrBusy
	}
	return nativeCatalogArtifact(ctx, tx, i, r.Name, name, "nuget", media)
}
