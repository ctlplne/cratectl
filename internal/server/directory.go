// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/directory"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	directorySessionTTL   = time.Minute
	directoryFailureLimit = 10
	directoryFailureSpan  = 5 * time.Minute
	directoryCacheLimit   = 10000
)

type directorySession struct {
	identity store.Identity
	expires  time.Time
	revision int64
}

type directoryFailures struct {
	count int
	since time.Time
}

type directoryState struct {
	mu       sync.Mutex
	sessions map[string]directorySession
	failures map[string]directoryFailures
}

func (s *Server) directory() *directoryState {
	s.directoryOnce.Do(func() {
		s.directoryState = &directoryState{sessions: map[string]directorySession{}, failures: map[string]directoryFailures{}}
	})
	return s.directoryState
}

// directoryUser recognizes Basic credentials for a directory user: a
// username of the form USER@TENANT and a directory password.
func directoryUser(r *http.Request) (user, tenant, password string, ok bool) {
	name, password, basic := r.BasicAuth()
	if !basic {
		return "", "", "", false
	}
	at := strings.LastIndexByte(name, '@')
	if at <= 0 {
		return "", "", "", false
	}
	return name[:at], name[at+1:], password, true
}

// directoryLogin authenticates a directory user, caching the resulting
// identity briefly under a digest of the credentials and throttling
// repeated failures. Every refusal is ErrUnauthenticated.
func (s *Server) directoryLogin(ctx context.Context, user, tenant, password string) (store.Identity, error) {
	if !directory.ValidUser(user) || password == "" || len(password) > 1024 {
		return store.Identity{}, store.ErrUnauthenticated
	}
	state := s.directory()
	key := crypt.Digest([]byte(tenant + "\x00" + user + "\x00" + password))
	principal := user + "@" + tenant
	now := time.Now()
	state.mu.Lock()
	if session, ok := state.sessions[key]; ok && now.Before(session.expires) {
		state.mu.Unlock()
		return session.identity, nil
	}
	if f := state.failures[principal]; f.count >= directoryFailureLimit && now.Sub(f.since) < directoryFailureSpan {
		state.mu.Unlock()
		return store.Identity{}, store.ErrUnauthenticated
	}
	state.mu.Unlock()
	settings, err := s.DB.Directory(ctx, tenant)
	role := ""
	if err == nil && settings.Enabled {
		bind, cancel := context.WithTimeout(ctx, 10*time.Second)
		role, err = directory.Authenticate(bind, settings.Config, user, password)
		cancel()
	} else if err == nil {
		err = store.ErrUnauthenticated
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if err != nil {
		f := state.failures[principal]
		if now.Sub(f.since) >= directoryFailureSpan {
			f = directoryFailures{since: now}
		}
		f.count++
		state.failures[principal] = f
		return store.Identity{}, store.ErrUnauthenticated
	}
	delete(state.failures, principal)
	identity := store.Identity{Tenant: tenant, Actor: user, Role: role}
	if len(state.sessions) >= directoryCacheLimit {
		state.sessions = map[string]directorySession{}
	}
	state.sessions[key] = directorySession{identity: identity, expires: now.Add(directorySessionTTL), revision: settings.Revision}
	go func() {
		journal, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = s.DB.RecordDirectoryLogin(journal, identity)
	}()
	return identity, nil
}

// directoryManagement serves GET and PUT /api/v1/directory; administrators.
func (s *Server) directoryManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "directory" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := s.DB.Directory(r.Context(), i.Tenant)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, settings)
	case http.MethodPut:
		var settings store.DirectorySettings
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil || json.Unmarshal(data, &settings) != nil {
			fail(w, 400, "invalid_directory", "Send {config: {url, user_dn_template, group_base_dn, group_filter, role_mappings, ca_pem, nested_groups}, enabled}.")
			return true
		}
		stored, err := s.DB.SetDirectory(r.Context(), i, settings)
		if err != nil {
			respondErr(w, err)
			return true
		}
		// Configuration changes end cached directory sessions at once.
		state := s.directory()
		state.mu.Lock()
		state.sessions = map[string]directorySession{}
		state.mu.Unlock()
		writeJSON(w, 200, stored)
	default:
		fail(w, 405, "method_not_allowed", "Read with GET; replace with PUT.")
	}
	return true
}

// emergencyManagement serves GET /api/v1/emergency-access: the tenant's
// emergency access record, for its administrators.
func (s *Server) emergencyManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "emergency-access" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		fail(w, 405, "method_not_allowed", "Emergency access is issued by the installation owner; review it with GET.")
		return true
	}
	grants, err := s.DB.EmergencyGrants(r.Context(), i)
	if err != nil {
		respondErr(w, err)
		return true
	}
	writeJSON(w, 200, map[string]any{"items": grants})
	return true
}

// projectionManagement serves GET /api/v1/projections (lag and state) and
// POST /api/v1/projections/rebuild; administrators.
func (s *Server) projectionManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "projections" && p != "projections/rebuild" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case p == "projections" && r.Method == http.MethodGet:
		status, err := s.DB.Projections(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, status)
	case p == "projections/rebuild" && r.Method == http.MethodPost:
		requeued, err := s.DB.RebuildProjections(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"requeued": requeued})
	default:
		fail(w, 405, "method_not_allowed", "Read projection lag with GET; rebuild with POST.")
	}
	return true
}
