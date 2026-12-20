// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

const (
	// gitLFSLockListBytes bounds one page of a remote's lock listing.
	gitLFSLockListBytes = 1 << 20
	// maxGitLFSMemberLocks bounds the locks a group lists from one member.
	maxGitLFSMemberLocks = 1000
	// maxGitLFSRemoteLockPages bounds the pages a group reads from one
	// proxy member's remote.
	maxGitLFSRemoteLockPages = 20
)

var (
	// errGitLFSLocksUnsupported reports a remote without the locking API.
	errGitLFSLocksUnsupported = errors.New("the remote does not offer Git LFS locking")
	// errGitLFSRemoteLocks reports a remote that did not list its locks.
	errGitLFSRemoteLocks = errors.New("the remote did not list its Git LFS locks")
	// errGitLFSMemberLocks reports a member holding more locks than a group
	// lists.
	errGitLFSMemberLocks = errors.New("a member holds more Git LFS locks than a group lists")
)

// gitLFSRemoteText accepts a bounded, valid UTF-8 string without controls,
// and an empty one only when empty is set.
func gitLFSRemoteText(s string, limit int, empty bool) bool {
	return (empty || s != "") && len(s) <= limit && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// gitLFSRemoteLockPage reads one page of a proxy's remote lock listing with
// the proxy's credential (ADR 0221). The remote's lock IDs, owners and
// cursor pass through unchanged once each is bounded.
func (s *Server) gitLFSRemoteLockPage(ctx context.Context, i store.Identity, repo store.Repository, query url.Values) ([]gitLFSLockJSON, string, error) {
	remote, failure := s.gitLFSRemote(i, repo)
	if failure != "" {
		return nil, "", errGitLFSRemoteLocks
	}
	defer remote.close()
	response, err := remote.origin.GetGitLFSLocks(ctx, query, gitLFSMedia)
	if errors.Is(err, upstream.ErrPath) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", errGitLFSRemoteLocks
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusNotImplemented:
		return nil, "", errGitLFSLocksUnsupported
	default:
		return nil, "", errGitLFSRemoteLocks
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, gitLFSLockListBytes+1))
	if err != nil || len(body) > gitLFSLockListBytes {
		return nil, "", errGitLFSRemoteLocks
	}
	var listing struct {
		Locks      []gitLFSLockJSON `json:"locks"`
		NextCursor string           `json:"next_cursor"`
	}
	if json.Unmarshal(body, &listing) != nil || len(listing.Locks) > maxGitLFSMemberLocks || !gitLFSRemoteText(listing.NextCursor, 2048, true) {
		return nil, "", errGitLFSRemoteLocks
	}
	for _, lock := range listing.Locks {
		if !gitLFSRemoteText(lock.ID, 256, false) || !gitLFSRemoteText(lock.Path, 4096, false) || !gitLFSRemoteText(lock.LockedAt, 64, true) || !gitLFSRemoteText(lock.Owner.Name, 256, true) {
			return nil, "", errGitLFSRemoteLocks
		}
	}
	if listing.Locks == nil {
		listing.Locks = []gitLFSLockJSON{}
	}
	return listing.Locks, listing.NextCursor, nil
}

// gitLFSGroupLocks collects, in ID order, the locks of the members of a group
// the caller may read: a hosted member's from its own locks, a proxy member's
// from its remote. A member whose remote offers no locking adds none; a
// member the caller cannot read is skipped, as for objects. One member with
// more than maxGitLFSMemberLocks is refused rather than listed in part.
func (s *Server) gitLFSGroupLocks(ctx context.Context, i store.Identity, group store.Repository, path, id, refspec string) ([]gitLFSLockJSON, error) {
	var all []gitLFSLockJSON
	seen := map[string]bool{}
	add := func(locks []gitLFSLockJSON) {
		for _, lock := range locks {
			if !seen[lock.ID] {
				seen[lock.ID] = true
				all = append(all, lock)
			}
		}
	}
	for _, name := range group.Settings.Members {
		member, err := s.DB.Repository(ctx, i, name)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if member.Format != store.GitLFSFormat {
			continue
		}
		switch member.Mode {
		case "hosted":
			locks, next, err := s.DB.GitLFSLocks(ctx, i, name, path, id, "", maxGitLFSMemberLocks)
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if next != "" {
				return nil, errGitLFSMemberLocks
			}
			views := make([]gitLFSLockJSON, 0, len(locks))
			for _, lock := range locks {
				views = append(views, gitLFSLockView(lock))
			}
			add(views)
		case "proxy":
			query := url.Values{"limit": {"100"}}
			for key, value := range map[string]string{"path": path, "id": id, "refspec": refspec} {
				if value != "" {
					query.Set(key, value)
				}
			}
			listed := 0
			for page := 0; ; page++ {
				locks, next, err := s.gitLFSRemoteLockPage(ctx, i, member, query)
				if errors.Is(err, errGitLFSLocksUnsupported) {
					break
				}
				if err != nil {
					return nil, err
				}
				if listed += len(locks); listed > maxGitLFSMemberLocks {
					return nil, errGitLFSMemberLocks
				}
				add(locks)
				if next == "" {
					break
				}
				if page+1 == maxGitLFSRemoteLockPages {
					return nil, errGitLFSMemberLocks
				}
				query.Set("cursor", next)
			}
		}
	}
	slices.SortFunc(all, func(a, b gitLFSLockJSON) int { return strings.Compare(a.ID, b.ID) })
	return all, nil
}

// gitLFSListedLocks answers a lock listing at a proxy or group, where
// git-lfs lists locks: it sends listings to the download endpoint and
// takes, verifies and releases locks at the push endpoint. A proxy passes
// its remote's listing through; a group lists its members' locks in ID
// order, paged by ID.
func (s *Server) gitLFSListedLocks(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	query := r.URL.Query()
	limit, err := strconv.Atoi(query.Get("limit"))
	if query.Get("limit") == "" {
		limit, err = 100, nil
	}
	if err != nil || limit < 1 {
		gitLFSLockMessage(w, 422, "Use a positive limit.")
		return
	}
	limit = min(limit, maxGitLFSMemberLocks)
	for key, values := range query {
		if len(values) != 1 || !gitLFSRemoteText(values[0], 2048, true) || key != "limit" && key != "path" && key != "id" && key != "cursor" && key != "refspec" {
			gitLFSLockMessage(w, 422, "List locks with path, id, cursor, limit and refspec, each at most once and within 2 KiB.")
			return
		}
	}
	var locks []gitLFSLockJSON
	next := ""
	switch repo.Mode {
	case "proxy":
		forward := url.Values{"limit": {strconv.Itoa(limit)}}
		for _, key := range []string{"path", "id", "cursor", "refspec"} {
			if value := query.Get(key); value != "" {
				forward.Set(key, value)
			}
		}
		locks, next, err = s.gitLFSRemoteLockPage(r.Context(), i, repo, forward)
	default:
		var all []gitLFSLockJSON
		all, err = s.gitLFSGroupLocks(r.Context(), i, repo, query.Get("path"), query.Get("id"), query.Get("refspec"))
		cursor := query.Get("cursor")
		start, _ := slices.BinarySearchFunc(all, cursor, func(lock gitLFSLockJSON, cursor string) int { return strings.Compare(lock.ID, cursor) })
		for start < len(all) && cursor != "" && all[start].ID <= cursor {
			start++
		}
		locks = all[start:min(start+limit, len(all))]
		if start+limit < len(all) {
			next = locks[len(locks)-1].ID
		}
	}
	switch {
	case errors.Is(err, errGitLFSLocksUnsupported):
		gitLFSLockMessage(w, http.StatusNotFound, "The remote does not offer file locking.")
		return
	case errors.Is(err, errGitLFSMemberLocks):
		gitLFSLockMessage(w, 422, "A member holds more than 1000 locks; list them at the member.")
		return
	case errors.Is(err, upstream.ErrPath):
		gitLFSLockMessage(w, 422, "List locks with path, id, cursor, limit and refspec, each at most once and within 2 KiB.")
		return
	case errors.Is(err, errGitLFSRemoteLocks):
		gitLFSLockMessage(w, http.StatusBadGateway, "The remote did not list its locks; try again.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	response := map[string]any{"locks": locks}
	if next != "" {
		response["next_cursor"] = next
	}
	writeGitLFSJSON(w, http.StatusOK, response)
}
