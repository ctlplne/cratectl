// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

// releasePackages names the index-derived formats whose hosted index lists
// each package from its stored row. A release entry of one of them must be a
// package the hosted index can list; promotion copies the row with its
// validated metadata, so the stage's index lists it there.
var releasePackages = map[string]func(context.Context, Artifact) error{
	HelmFormat: func(_ context.Context, a Artifact) error {
		if strings.HasSuffix(a.Path, helmchart.ProvenanceSuffix) {
			_, err := ValidateHelmProvenanceArtifact(a)
			return err
		}
		_, err := ValidateHelmArtifact(a)
		return err
	},
	RubyGemsFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateRubyGemArtifact(a)
		return err
	},
	// A Composer proxy's first-fetch locators are not hosted distributions.
	"composer": func(_ context.Context, a Artifact) error {
		if _, ok := composer.ParseDistribution(a.Path); !ok {
			return ErrConflict
		}
		_, err := decodeComposerPackage(a)
		return err
	},
	"conda": func(_ context.Context, a Artifact) error {
		_, err := ValidateCondaArtifact(a)
		return err
	},
	"cargo": func(_ context.Context, a Artifact) error {
		_, err := CargoArtifactEntry(a)
		return err
	},
	"nuget": func(ctx context.Context, a Artifact) error {
		_, err := ValidateNuGetArtifact(ctx, a)
		return err
	},
	// One representation of a Go module version; releaseBundlesInTx adds the
	// other two.
	"go": func(_ context.Context, a Artifact) error {
		_, err := ValidateGoModuleArtifact(a)
		return err
	},
}

// checkReleasePackage refuses an entry its format's hosted index could not
// list.
func checkReleasePackage(ctx context.Context, format string, a Artifact) error {
	validate := releasePackages[format]
	if validate == nil {
		return nil
	}
	if validate(ctx, a) != nil {
		return fmt.Errorf("%w: %s is not a %s package a hosted index can list", ErrConflict, a.Path, format)
	}
	return nil
}

// releasePackageEvidenceInTx adds a Helm chart's provenance file, readable
// under current policy, as evidence of the chart.
func releasePackageEvidenceInTx(ctx context.Context, tx pgx.Tx, r Repository, a ReleaseArtifact) (*ReleaseArtifact, error) {
	if r.Format != HelmFormat || strings.HasSuffix(a.Path, helmchart.ProvenanceSuffix) {
		return nil, nil
	}
	p := a.Path + helmchart.ProvenanceSuffix
	stored, err := readArtifact(ctx, tx, r.Name, p, r.RequireReview, repositoryReadBudget(r))
	if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	provenance, err := ValidateHelmProvenanceArtifact(stored)
	if err != nil || provenance.ChartDigest != a.Digest {
		return nil, nil
	}
	return &ReleaseArtifact{Repository: a.Repository, Path: p, Digest: stored.Digest, Size: stored.Size, EvidenceFor: a.Path}, nil
}

// releaseBundlesInTx adds the other representations of each Go module
// version named. A version's ZIP, go.mod and info are one unit the hosted
// proxy serves together, so a release carries all three, each read under
// current policy, and they must agree on the version's digests.
func releaseBundlesInTx(ctx context.Context, tx pgx.Tx, i Identity, named []ReleaseArtifact) ([]ReleaseArtifact, error) {
	out := slices.Clone(named)
	have := map[string]bool{}
	for _, a := range named {
		have[a.Repository+"\x00"+a.Path] = true
	}
	bundled := map[string]bool{}
	for _, a := range named {
		r, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
		if err != nil {
			return nil, err
		}
		if r.Format != "go" {
			continue
		}
		request, err := gomodule.ParseRequest(a.Path)
		if err != nil || request.Version == "" {
			return nil, fmt.Errorf("%w: %s is not a Go module version", ErrConflict, a.Path)
		}
		prefix := request.Coordinate.Prefix()
		if prefix == "" {
			return nil, fmt.Errorf("%w: %s is not a Go module version", ErrConflict, a.Path)
		}
		if bundled[a.Repository+"\x00"+prefix] {
			continue
		}
		bundled[a.Repository+"\x00"+prefix] = true
		bundle := make([]Artifact, 0, 3)
		for _, kind := range []string{"info", "mod", "zip"} {
			p := prefix + "." + kind
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, p)
			if errors.Is(err, ErrNotFound) {
				return nil, fmt.Errorf("%w: %s/%s lacks its %s", ErrConflict, a.Repository, prefix, kind)
			}
			if err != nil {
				return nil, err
			}
			bundle = append(bundle, stored)
			if !have[a.Repository+"\x00"+p] {
				have[a.Repository+"\x00"+p] = true
				out = append(out, ReleaseArtifact{Repository: a.Repository, Path: p, Digest: stored.Digest, Size: stored.Size})
			}
		}
		if _, err := validateGoModuleBundle(bundle); err != nil {
			return nil, fmt.Errorf("%w: %s/%s is not one complete module version", ErrConflict, a.Repository, prefix)
		}
	}
	return out, nil
}

// releasePackageTargetInTx checks one entry against its stage target before
// promotion records it there. A registry holds one spelling of each crate
// name, so a crate spelled differently at the target, or by another entry of
// the promotion (spellings), is a conflict; and a crate new to the target
// brings its source owners, so that later publications there need its
// owners as they did at the source.
func releasePackageTargetInTx(ctx context.Context, tx pgx.Tx, i Identity, format, source, target string, a Artifact, spellings map[string]string) error {
	if format != "cargo" {
		return nil
	}
	entry, err := CargoArtifactEntry(a)
	if err != nil {
		return err
	}
	prefix, err := cargo.ArtifactPrefix(entry.Name)
	if err != nil {
		return ErrConflict
	}
	key, _ := cargo.CollisionKey(entry.Name)
	if prior, ok := spellings[target+"\x00"+key]; ok && prior != entry.Name {
		return fmt.Errorf("%w: the release spells the crate %s two ways", ErrConflict, entry.Name)
	}
	spellings[target+"\x00"+key] = entry.Name
	var existing *string
	err = tx.QueryRow(ctx, `SELECT left(metadata->>'name',65) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) ORDER BY path LIMIT 1`, i.Tenant, target, prefix).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && (existing == nil || *existing != entry.Name) {
		return fmt.Errorf("%w: %s spells the crate %s differently", ErrConflict, target, entry.Name)
	}
	_, err = tx.Exec(ctx, `INSERT INTO cratectl.cargo_crate_owners(tenant,repository,crate_key,actor)
SELECT tenant,$3,crate_key,actor FROM cratectl.cargo_crate_owners
WHERE tenant=$1 AND repository=$2 AND crate_key=$4 AND active
AND NOT EXISTS(SELECT 1 FROM cratectl.cargo_crate_owners WHERE tenant=$1 AND repository=$3 AND crate_key=$4 AND active)
ON CONFLICT(tenant,repository,crate_key,actor) DO UPDATE SET active=true`, i.Tenant, source, target, key)
	return err
}
