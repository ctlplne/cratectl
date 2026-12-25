// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// gitLFSLockBodyBytes bounds a locking API request body.
const gitLFSLockBodyBytes = 64 << 10

type gitLFSLockOwner struct {
	Name string `json:"name"`
}

type gitLFSLockJSON struct {
	ID       string          `json:"id"`
	Path     string          `json:"path"`
	LockedAt string          `json:"locked_at"`
	Owner    gitLFSLockOwner `json:"owner"`
}

type gitLFSLockRef struct {
	Name string `json:"name"`
}

func gitLFSLockView(lock store.GitLFSLock) gitLFSLockJSON {
	return gitLFSLockJSON{ID: lock.ID, Path: lock.Path, LockedAt: lock.LockedAt.UTC().Format(time.RFC3339), Owner: gitLFSLockOwner{Name: lock.Owner}}
}

func writeGitLFSJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", gitLFSMedia)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func gitLFSLockMessage(w http.ResponseWriter, status int, message string) {
	writeGitLFSJSON(w, status, map[string]string{"message": message})
}

// readGitLFSLockBody decodes a bounded JSON request body into v.
func readGitLFSLockBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, gitLFSLockBodyBytes)
	if err := json.UnmarshalRead(body, v); err != nil {
		gitLFSLockMessage(w, 422, "Send one JSON object within 64 KiB, as git-lfs does.")
		return false
	}
	return true
}

// gitLFSLocks serves the Git LFS file locking API (ADR 0086) for a hosted
// repository: create, list, verify and unlock. Creating, verifying and
// unlocking need write access; listing needs read access. Proxies and groups
// list locks (ADR 0221) and answer the rest 404, which stock git-lfs reads
// as a server without locking: clients lock where they push.
func (s *Server) gitLFSLocks(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" {
		if p == "locks" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.gitLFSListedLocks(w, r, i, repo)
			return
		}
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx := r.Context()
	id, unlock := strings.CutSuffix(strings.TrimPrefix(p, "locks/"), "/unlock")
	switch {
	case p == "locks" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		query := r.URL.Query()
		limit, err := strconv.Atoi(query.Get("limit"))
		if query.Get("limit") == "" {
			limit, err = 100, nil
		}
		if err != nil || limit < 1 {
			gitLFSLockMessage(w, 422, "Use a positive limit.")
			return
		}
		locks, next, err := s.DB.GitLFSLocks(ctx, i, repo.Name, query.Get("path"), query.Get("id"), query.Get("cursor"), limit)
		if err != nil {
			respondErr(w, err)
			return
		}
		out := make([]gitLFSLockJSON, 0, len(locks))
		for _, lock := range locks {
			out = append(out, gitLFSLockView(lock))
		}
		response := map[string]any{"locks": out}
		if next != "" {
			response["next_cursor"] = next
		}
		writeGitLFSJSON(w, http.StatusOK, response)
	case p == "locks" && r.Method == http.MethodPost:
		var request struct {
			Path string        `json:"path"`
			Ref  gitLFSLockRef `json:"ref"`
		}
		if !readGitLFSLockBody(w, r, &request) {
			return
		}
		if !store.ValidGitLFSLockPath(request.Path) || len(request.Ref.Name) > 1024 {
			gitLFSLockMessage(w, 422, "Lock one relative file path of at most 1024 bytes, without dot segments.")
			return
		}
		lock, err := s.DB.CreateGitLFSLock(ctx, i, repo.Name, request.Path, request.Ref.Name)
		if errors.Is(err, store.ErrConflict) && lock.ID != "" {
			writeGitLFSJSON(w, http.StatusConflict, map[string]any{"lock": gitLFSLockView(lock), "message": "already created lock"})
			return
		}
		if errors.Is(err, store.ErrMetadataLimit) {
			gitLFSLockMessage(w, 422, "This repository holds the most locks it may; release some first.")
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		writeGitLFSJSON(w, http.StatusCreated, map[string]any{"lock": gitLFSLockView(lock)})
	case p == "locks/verify" && r.Method == http.MethodPost:
		var request struct {
			Cursor string        `json:"cursor"`
			Limit  int           `json:"limit"`
			Ref    gitLFSLockRef `json:"ref"`
		}
		if !readGitLFSLockBody(w, r, &request) {
			return
		}
		if request.Limit < 1 {
			request.Limit = 100
		}
		locks, next, err := s.DB.GitLFSLocks(ctx, i, repo.Name, "", "", request.Cursor, request.Limit)
		if err != nil {
			respondErr(w, err)
			return
		}
		ours, theirs := []gitLFSLockJSON{}, []gitLFSLockJSON{}
		for _, lock := range locks {
			if lock.Owner == i.Actor {
				ours = append(ours, gitLFSLockView(lock))
			} else {
				theirs = append(theirs, gitLFSLockView(lock))
			}
		}
		response := map[string]any{"ours": ours, "theirs": theirs}
		if next != "" {
			response["next_cursor"] = next
		}
		writeGitLFSJSON(w, http.StatusOK, response)
	case unlock && id != "" && !strings.Contains(id, "/") && r.Method == http.MethodPost:
		var request struct {
			Force bool          `json:"force"`
			Ref   gitLFSLockRef `json:"ref"`
		}
		if !readGitLFSLockBody(w, r, &request) {
			return
		}
		lock, err := s.DB.DeleteGitLFSLock(ctx, i, repo.Name, id, request.Force)
		if errors.Is(err, store.ErrDenied) {
			gitLFSLockMessage(w, 403, "Only the lock's owner may release it, or an administrator with force.")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			gitLFSLockMessage(w, 404, "No such lock.")
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		writeGitLFSJSON(w, http.StatusOK, map[string]any{"lock": gitLFSLockView(lock)})
	default:
		respondErr(w, store.ErrNotFound)
	}
}
