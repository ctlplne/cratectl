// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Git LFS file locks (ADR 0086): a writer locks a path in a hosted Git LFS
// repository so other writers' pushes that change it are refused by their
// stock git-lfs until the lock is released. Locks are journaled mutations
// under forced RLS.
const (
	// GitLFSLocksPerRepository bounds the locks one repository holds.
	GitLFSLocksPerRepository = 10000
	gitLFSLockPathBytes      = 1024
)

// ErrGitLFSLockPath refuses a lock path or ref git-lfs would not send; the
// server checks requests with ValidGitLFSLockPath first.
var ErrGitLFSLockPath = errors.New("invalid Git LFS lock path")

// GitLFSLock is one file lock.
type GitLFSLock struct {
	ID       string
	Path     string
	Ref      string
	Owner    string
	LockedAt time.Time
}

// ValidGitLFSLockPath reports whether path names a file as git-lfs sends
// it: a relative, slash-separated path without control characters or dot
// segments.
func ValidGitLFSLockPath(path string) bool {
	if path == "" || len(path) > gitLFSLockPathBytes || !utf8.ValidString(path) || strings.HasPrefix(path, "/") {
		return false
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return false
		}
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// gitLFSLockRepository checks that repo is a hosted Git LFS repository the
// caller may use as required.
func gitLFSLockRepository(ctx context.Context, tx pgx.Tx, i Identity, repo, use string) error {
	r, err := repositoryInTx(ctx, tx, i, repo, use)
	if err != nil {
		return err
	}
	if r.Format != GitLFSFormat || r.Mode != "hosted" {
		return ErrNotFound
	}
	return nil
}

func scanGitLFSLock(row pgx.Row) (GitLFSLock, error) {
	var lock GitLFSLock
	var ref *string
	if err := row.Scan(&lock.ID, &lock.Path, &ref, &lock.Owner, &lock.LockedAt); err != nil {
		return lock, err
	}
	if ref != nil {
		lock.Ref = *ref
	}
	return lock, nil
}

// CreateGitLFSLock locks path for the caller. When the path is already
// locked it returns that lock and ErrConflict.
func (s *Store) CreateGitLFSLock(ctx context.Context, i Identity, repo, path, ref string) (GitLFSLock, error) {
	if !ValidGitLFSLockPath(path) || len(ref) > gitLFSLockPathBytes || !utf8.ValidString(ref) {
		return GitLFSLock{}, ErrGitLFSLockPath
	}
	id, err := crypt.Token()
	if err != nil {
		return GitLFSLock{}, err
	}
	var lock GitLFSLock
	_, err = s.Mutate(ctx, i, "", "", "git_lfs.lock.created", func(tx pgx.Tx) (any, int, error) {
		if err := gitLFSLockRepository(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		existing, err := scanGitLFSLock(tx.QueryRow(ctx, `SELECT id,path,ref,owner,locked_at FROM cratectl.git_lfs_locks WHERE tenant=$1 AND repository=$2 AND path=$3`,
			i.Tenant, repo, path))
		if err == nil {
			lock = existing
			return nil, 0, ErrConflict
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, err
		}
		var held int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM cratectl.git_lfs_locks WHERE tenant=$1 AND repository=$2 LIMIT $3) l`,
			i.Tenant, repo, GitLFSLocksPerRepository).Scan(&held); err != nil {
			return nil, 0, err
		}
		if held >= GitLFSLocksPerRepository {
			return nil, 0, ErrMetadataLimit
		}
		var stored *string
		if ref != "" {
			stored = &ref
		}
		lock, err = scanGitLFSLock(tx.QueryRow(ctx, `INSERT INTO cratectl.git_lfs_locks(tenant,repository,id,path,ref,owner) VALUES($1,$2,$3,$4,$5,$6)
RETURNING id,path,ref,owner,locked_at`, i.Tenant, repo, id, path, stored, i.Actor))
		if err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": path, "lock": id, "owner": i.Actor}, 201, nil
	})
	return lock, err
}

// GitLFSLocks lists a repository's locks in ID order after cursor, at most
// limit, filtered by path or ID when given, and the cursor of the next page.
func (s *Store) GitLFSLocks(ctx context.Context, i Identity, repo, path, id, cursor string, limit int) ([]GitLFSLock, string, error) {
	limit = min(max(limit, 1), 1000)
	var locks []GitLFSLock
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		locks = nil
		if err := gitLFSLockRepository(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,path,ref,owner,locked_at FROM cratectl.git_lfs_locks
WHERE tenant=$1 AND repository=$2 AND ($3='' OR path=$3) AND ($4='' OR id=$4) AND id>$5 ORDER BY id COLLATE "C" LIMIT $6`,
			i.Tenant, repo, path, id, cursor, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			lock, err := scanGitLFSLock(rows)
			if err != nil {
				return err
			}
			locks = append(locks, lock)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(locks) > limit {
		locks, next = locks[:limit], locks[limit-1].ID
	}
	return locks, next, nil
}

// DeleteGitLFSLock releases a lock. Only its owner may, or an administrator
// with force.
func (s *Store) DeleteGitLFSLock(ctx context.Context, i Identity, repo, id string, force bool) (GitLFSLock, error) {
	var lock GitLFSLock
	_, err := s.Mutate(ctx, i, "", "", "git_lfs.lock.deleted", func(tx pgx.Tx) (any, int, error) {
		if err := gitLFSLockRepository(ctx, tx, i, repo, "write"); err != nil {
			return nil, 0, err
		}
		var err error
		lock, err = scanGitLFSLock(tx.QueryRow(ctx, `SELECT id,path,ref,owner,locked_at FROM cratectl.git_lfs_locks WHERE tenant=$1 AND repository=$2 AND id=$3`,
			i.Tenant, repo, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		if err != nil {
			return nil, 0, err
		}
		if lock.Owner != i.Actor && !(force && i.Role == "admin") {
			return nil, 0, ErrDenied
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.git_lfs_locks WHERE tenant=$1 AND repository=$2 AND id=$3`, i.Tenant, repo, id); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": lock.Path, "lock": id, "owner": lock.Owner, "forced": lock.Owner != i.Actor}, 200, nil
	})
	return lock, err
}
