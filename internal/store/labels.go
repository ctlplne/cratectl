// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Repository labels and artifact properties are tenant-scoped key/value
// pairs for organizing and finding content. They grant nothing.
const (
	MaxLabels        = 64
	MaxProperties    = 64
	maxLabelValue    = 256
	maxPropertyValue = 1024
)

var labelKey = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// ValidLabelKey accepts a label or property key.
func ValidLabelKey(key string) bool { return labelKey.MatchString(key) }

// ValidProperties accepts a set of artifact properties.
func ValidProperties(properties map[string]string) bool {
	return validPairs(properties, MaxProperties, maxPropertyValue)
}

func validPairs(pairs map[string]string, limit, valueBytes int) bool {
	if len(pairs) > limit {
		return false
	}
	for key, value := range pairs {
		if !ValidLabelKey(key) || len(value) > valueBytes || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func readPairs(ctx context.Context, tx pgx.Tx, query string, args ...any) (map[string]string, error) {
	out := map[string]string{}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

// RepositoryLabels reads a repository's labels for a reader of it.
func (s *Store) RepositoryLabels(ctx context.Context, i Identity, repo string) (map[string]string, error) {
	var out map[string]string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		var err error
		out, err = readPairs(ctx, tx, `SELECT key,value FROM cratectl.repository_labels WHERE repository=$1 ORDER BY key`, repo)
		return err
	})
	return out, err
}

// SetRepositoryLabels replaces a repository's labels; administrators and the
// repository's owners only.
func (s *Store) SetRepositoryLabels(ctx context.Context, i Identity, repo string, labels map[string]string) error {
	if !validPairs(labels, MaxLabels, maxLabelValue) {
		return ErrConflict
	}
	// Labels apply to every repository mode, so this is not a content write.
	_, err := s.Mutate(ctx, i, "", "", "repository.labels.changed", func(tx pgx.Tx) (any, int, error) {
		// Administrators and the repository's owners label it. Ownership
		// delegates management, not content access, so an owner needs no read
		// grant.
		if i.Role == "admin" {
			if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
				return nil, 0, err
			}
		} else if owner, err := ownsRepositoryInTx(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		} else if !owner {
			return nil, 0, ErrDenied
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.repository_labels WHERE repository=$1`, repo); err != nil {
			return nil, 0, err
		}
		for key, value := range labels {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_labels(tenant,repository,key,value) VALUES($1,$2,$3,$4)`, i.Tenant, repo, key, value); err != nil {
				return nil, 0, err
			}
		}
		return map[string]any{"repository": repo, "labels": labels}, 200, nil
	})
	return err
}

// ArtifactProperties reads an artifact's properties for a reader who can see
// the artifact under current policy.
func (s *Store) ArtifactProperties(ctx context.Context, i Identity, repo, path string) (map[string]string, error) {
	var out map[string]string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if _, err := readArtifact(ctx, tx, repo, path, r.RequireReview, repositoryReadBudget(r)); err != nil {
			return err
		}
		out, err = readPairs(ctx, tx, `SELECT key,value FROM cratectl.artifact_properties WHERE repository=$1 AND path=$2 ORDER BY key`, repo, path)
		return err
	})
	return out, err
}

// SetArtifactProperties replaces a stored artifact's properties; writers of
// the repository only. A deleted artifact keeps its properties unchanged.
func (s *Store) SetArtifactProperties(ctx context.Context, i Identity, repo, path string, properties map[string]string) error {
	if !validPairs(properties, MaxProperties, maxPropertyValue) || len(path) > 2048 {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "artifact.properties.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryInTx(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, path).Scan(&exists); err != nil {
			return nil, 0, err
		}
		if !exists {
			return nil, 0, ErrNotFound
		}
		if err := notDeletedInTx(ctx, tx, repo, path); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.artifact_properties WHERE repository=$1 AND path=$2`, repo, path); err != nil {
			return nil, 0, err
		}
		for key, value := range properties {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_properties(tenant,repository,path,key,value) VALUES($1,$2,$3,$4,$5)`, i.Tenant, repo, path, key, value); err != nil {
				return nil, 0, err
			}
		}
		return map[string]any{"repository": repo, "path": path, "properties": properties}, 200, nil
	})
	return err
}

// ParseSelector splits a KEY=VALUE selector.
func ParseSelector(selector string) (string, string, error) {
	key, value, ok := strings.Cut(selector, "=")
	if !ok || !ValidLabelKey(key) || len(value) > maxPropertyValue {
		return "", "", errors.New("use KEY=VALUE")
	}
	return key, value, nil
}
