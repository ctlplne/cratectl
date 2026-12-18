// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

// releasePackages names the index-derived formats whose hosted index lists
// each package from its stored row. A release entry of one of them must be a
// package the hosted index can list; promotion copies the row with its
// validated metadata, so the stage's index lists it there.
var releasePackages = map[string]func(Artifact) error{
	HelmFormat: func(a Artifact) error {
		if strings.HasSuffix(a.Path, helmchart.ProvenanceSuffix) {
			_, err := ValidateHelmProvenanceArtifact(a)
			return err
		}
		_, err := ValidateHelmArtifact(a)
		return err
	},
	RubyGemsFormat: func(a Artifact) error {
		_, err := ValidateRubyGemArtifact(a)
		return err
	},
	// A Composer proxy's first-fetch locators are not hosted distributions.
	"composer": func(a Artifact) error {
		if _, ok := composer.ParseDistribution(a.Path); !ok {
			return ErrConflict
		}
		_, err := decodeComposerPackage(a)
		return err
	},
	"conda": func(a Artifact) error {
		_, err := ValidateCondaArtifact(a)
		return err
	},
}

// checkReleasePackage refuses an entry its format's hosted index could not
// list.
func checkReleasePackage(format string, a Artifact) error {
	validate := releasePackages[format]
	if validate == nil {
		return nil
	}
	if validate(a) != nil {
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
