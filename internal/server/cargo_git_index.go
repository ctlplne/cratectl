// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vcs"
)

// The legacy git index (ADR 0219). Before sparse indexes, Cargo read a
// registry's index by fetching a git repository over git's smart HTTP
// protocol, and it still does for a registry whose index URL has no sparse+
// prefix. A hosted Cargo repository serves its index that way at
// /cargo/REPO/index.git, as one commit built for each request from the same
// files its sparse index serves the caller: config.json and each crate's
// index file at its index path. The commit has no parent and a fixed time,
// so the same index is always the same commit, and nothing is stored.

const (
	// maxCargoGitIndexCrates bounds the crates one git index holds.
	maxCargoGitIndexCrates = 10000
	// maxCargoGitIndexBytes bounds the index files one git index holds.
	maxCargoGitIndexBytes = 64 << 20
	// maxUploadPackRequest bounds an upload-pack request.
	maxUploadPackRequest = 64 << 10
)

// cargoGitIndexSnapshot builds the caller's view of a hosted repository's
// index as one commit.
func (s *Server) cargoGitIndexSnapshot(ctx context.Context, i store.Identity, repo store.Repository, root string) (string, []vcs.Object, error) {
	names, err := s.DB.CargoIndexNames(ctx, i, repo.Name, maxCargoGitIndexCrates)
	if err != nil {
		return "", nil, err
	}
	config, err := json.Marshal(map[string]any{"dl": root + "/download/{crate}/{version}", "api": root, "auth-required": true})
	if err != nil {
		return "", nil, err
	}
	files := map[string][]byte{"config.json": config}
	total := len(config)
	for _, name := range names {
		p, err := cargo.IndexPath(name)
		if err != nil {
			continue
		}
		data, err := s.DB.CargoIndex(ctx, i, repo.Name, name, s.NativeVersionLimit, s.NativeMetadataBytes)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		if total += len(data); total > maxCargoGitIndexBytes {
			return "", nil, store.ErrMetadataLimit
		}
		files[p] = data
	}
	return vcs.Snapshot(files, "cratectl <cratectl@localhost>", time.Unix(1, 0), "cratectl index\n")
}

func (s *Server) cargoGitIndex(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, root, rest string) {
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	switch {
	case rest == "info/refs" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		if r.URL.Query().Get("service") != "git-upload-pack" {
			fail(w, 403, "cargo_git_index_read_only", "The git index answers git's smart HTTP upload-pack service only; publish with cargo publish.")
			return
		}
		commit, _, err := s.cargoGitIndexSnapshot(ctx, i, repo, root)
		if err != nil {
			respondErr(w, err)
			return
		}
		var body strings.Builder
		body.WriteString(vcs.Pkt("# service=git-upload-pack\n") + vcs.Flush)
		body.WriteString(vcs.Pkt(commit + " HEAD\x00symref=HEAD:refs/heads/master agent=cratectl\n"))
		body.WriteString(vcs.Pkt(commit+" refs/heads/master\n") + vcs.Flush)
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = io.WriteString(w, body.String())
	case rest == "git-upload-pack" && r.Method == http.MethodPost:
		wants, err := readUploadPackWants(r)
		if err != nil {
			fail(w, 400, "invalid_upload_pack", "Send a git upload-pack request naming the advertised commit.")
			return
		}
		commit, objects, err := s.cargoGitIndexSnapshot(ctx, i, repo, root)
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		w.Header().Set("Cache-Control", "no-cache")
		for _, want := range wants {
			if want != commit {
				// The index changed since the client read its refs; it fetches
				// again.
				_, _ = io.WriteString(w, vcs.Pkt("ERR upload-pack: not our ref "+want+"\n"))
				return
			}
		}
		// Every object of the commit, whole: the client holds no part of a
		// parentless commit it does not have.
		var pack bytes.Buffer
		writer, err := vcs.NewPackWriter(&pack, len(objects))
		for _, o := range objects {
			if err == nil {
				err = writer.Add(o.Kind, o.Content)
			}
		}
		if err == nil {
			err = writer.Close()
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		_, _ = io.WriteString(w, vcs.Pkt("NAK\n"))
		_, _ = w.Write(pack.Bytes())
	default:
		w.Header().Set("Allow", "GET, POST")
		respondErr(w, store.ErrNotFound)
	}
}

// readUploadPackWants reads an upload-pack request's wants: pkt-lines
// "want ID" before a flush, then haves, which a parentless commit makes
// irrelevant, up to "done". Capabilities after the first want are ignored.
func readUploadPackWants(r *http.Request) ([]string, error) {
	var body io.Reader = io.LimitReader(r.Body, maxUploadPackRequest+1)
	if r.Header.Get("Content-Encoding") == "gzip" {
		z, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		body = io.LimitReader(z, maxUploadPackRequest+1)
	}
	raw, err := io.ReadAll(body)
	if err != nil || len(raw) > maxUploadPackRequest {
		return nil, errors.New("upload-pack request too large")
	}
	reader := bytes.NewReader(raw)
	var wants []string
	for {
		payload, flush, err := vcs.ReadPkt(reader)
		if err != nil {
			break
		}
		if flush {
			continue
		}
		line := strings.TrimSuffix(string(payload), "\n")
		if line == "done" {
			break
		}
		if id, ok := strings.CutPrefix(line, "want "); ok {
			id, _, _ = strings.Cut(id, " ")
			if !vcs.ValidID(id) || len(wants) >= 16 {
				return nil, errors.New("invalid want")
			}
			wants = append(wants, id)
		}
	}
	if len(wants) == 0 {
		return nil, errors.New("no want")
	}
	return wants, nil
}
