// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// edge-sync keeps an edge cratectl installation in step with the releases a
// source distributes to it (ADR 0147). Each pass lists the destination's
// distributions at the source; downloads each open release bundle,
// resuming a partial download with Range and If-Range; imports it through
// the same verification as dist-import (the customer's signature under a
// trusted key before any file is read, then every file's size and SHA-256)
// into the edge's mapped repositories; and returns the receipt. When the
// source withdraws a release the edge had imported, the edge retires those
// files through its lifecycle API so its clients can no longer fetch them.
// State lives in a private directory, so an interrupted pass resumes.

type edgeRelease struct {
	State      string           `json:"state"`
	ETag       string           `json:"etag,omitempty"`
	Files      []store.Artifact `json:"files,omitempty"`
	Updated    time.Time        `json:"updated_at"`
	Retirement string           `json:"retirement,omitempty"`
}

type edgeState struct {
	Releases map[string]*edgeRelease `json:"releases"`
}

func runEdgeSync(args []string, out io.Writer) error {
	f := flag.NewFlagSet("edge-sync", flag.ContinueOnError)
	sourceConfig := f.String("source-config", "", "owner-private client JSON for the source cratectl, with a writer credential to acknowledge")
	configuration := f.String("config", "", "owner-private client JSON for this edge cratectl")
	destination := f.String("destination", "", "this edge's destination name, as the source named it")
	key := f.String("trusted-key", "", "PEM public key that must have signed every bundle document")
	stateDir := f.String("state", "", "private directory for partial downloads and sync state")
	timeout := f.Duration("timeout", time.Hour, "total time for one pass, at most 24h")
	var mappings []string
	f.Func("map", "SOURCE=TARGET repository mapping", func(v string) error { mappings = append(mappings, v); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *sourceConfig == "" || *configuration == "" || !store.Name.MatchString(*destination) || *key == "" || *stateDir == "" || len(mappings) == 0 || *timeout <= 0 || *timeout > 24*time.Hour {
		return errors.New("supply source-config, config, destination, trusted-key, state and --map SOURCE=TARGET")
	}
	targets := map[string]string{}
	for _, m := range mappings {
		src, dst, ok := strings.Cut(m, "=")
		if !ok || !store.Name.MatchString(src) || !store.Name.MatchString(dst) {
			return fmt.Errorf("invalid mapping %q", m)
		}
		targets[src] = dst
	}
	trusted, err := configfile.ReadBytes(*key, 64<<10, false)
	if err != nil {
		return errors.New("cannot read the trusted key")
	}
	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		return err
	}
	source, closeSource, err := openAgentClient(*sourceConfig)
	if err != nil {
		return err
	}
	defer closeSource()
	edge, closeEdge, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer closeEdge()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	state := edgeState{Releases: map[string]*edgeRelease{}}
	if raw, err := os.ReadFile(filepath.Join(*stateDir, "edge-state.json")); err == nil {
		if json.Unmarshal(raw, &state) != nil || state.Releases == nil {
			return errors.New("the edge state is unreadable; preserve it and inspect it before resuming")
		}
	}
	save := func() error { return writeState(*stateDir, "edge-state.json", state) }

	hidden := 0
	report := map[string]any{"destination": *destination, "imported": []string{}, "acknowledged": []string{}, "retired": []string{}, "waiting": []string{}}
	add := func(field, value string) { report[field] = append(report[field].([]string), value) }
	for d, err := range distributionsTo(ctx, source, *destination, &hidden) {
		if err != nil {
			return err
		}
		id := d.Name + "@" + d.Version
		r := state.Releases[id]
		if r == nil {
			r = &edgeRelease{State: "new"}
			state.Releases[id] = r
		}
		switch d.State {
		case "pending":
			if r.State == "acknowledged" {
				continue
			}
			bundle := filepath.Join(*stateDir, safeName(id)+".tar")
			etag, err := resumeBundle(ctx, source, d.Name, d.Version, *destination, bundle, r.ETag)
			r.ETag = etag
			if err != nil {
				save()
				return fmt.Errorf("download %s: %w; run edge-sync again to resume", id, err)
			}
			doc, err := importBundle(ctx, bundle, trusted, edge, targets)
			if err != nil {
				save()
				return fmt.Errorf("import %s: %w", id, err)
			}
			r.Files = r.Files[:0]
			for _, file := range doc.Files {
				r.Files = append(r.Files, store.Artifact{Path: targets[file.Repository] + "/" + file.Path, Digest: file.SHA256, Size: file.Size})
			}
			r.State, r.Updated = "imported", time.Now().UTC()
			add("imported", id)
			if err := save(); err != nil {
				return err
			}
			receipt, _ := json.Marshal(receiptFor(*destination, doc))
			endpoint := "/api/v1/releases/" + url.PathEscape(d.Name) + "/" + url.PathEscape(d.Version) + "/distributions/" + url.PathEscape(*destination) + "/acknowledgment"
			if body, status, err := source.doKeyed(ctx, "POST", endpoint, receipt, "edge-ack-"+crypt.Digest([]byte(id + *destination))[:32]); err != nil || status != 200 {
				return fmt.Errorf("acknowledge %s: HTTP %d %s", id, status, bytes.TrimSpace(body))
			}
			r.State, r.Updated = "acknowledged", time.Now().UTC()
			add("acknowledged", id)
			os.Remove(bundle)
		case "acknowledged":
			// Already received here (or by an earlier edge state); nothing to do.
			continue
		case "withdrawn":
			if r.State != "imported" && r.State != "acknowledged" {
				continue
			}
			for _, file := range r.Files {
				repo, filePath, _ := strings.Cut(file.Path, "/")
				if err := retireOnEdge(ctx, edge, repo, filePath, file.Digest, "withdrawn by the source: "+id); err != nil {
					save()
					return fmt.Errorf("retire %s: %w", file.Path, err)
				}
			}
			r.State, r.Retirement, r.Updated = "retired", "withdrawn at source", time.Now().UTC()
			add("retired", id)
		default:
			add("waiting", id+" ("+d.State+")")
		}
		if err := save(); err != nil {
			return err
		}
	}
	// Releases that this credential may not read stay pending at the source.
	report["hidden"] = hidden
	return json.NewEncoder(out).Encode(report)
}

// distributionsTo reads the releases distributed to a destination page by
// page, and counts those that the credential may not read.
func distributionsTo(ctx context.Context, source agentClient, destination string, hidden *int) iter.Seq2[store.DestinationDistribution, error] {
	return func(yield func(store.DestinationDistribution, error) bool) {
		query := url.Values{"destination": {destination}}
		for {
			raw, status, err := source.do(ctx, "GET", "/api/v1/distributions?"+query.Encode(), nil, 16<<20)
			var page store.DestinationPage
			switch {
			case err != nil || status != 200:
				err = fmt.Errorf("cannot list this destination's distributions at the source (HTTP %d)", status)
			case json.Unmarshal(raw, &page) != nil:
				err = errors.New("unreadable distribution list")
			}
			if err != nil {
				yield(store.DestinationDistribution{}, err)
				return
			}
			*hidden += page.Hidden
			for _, d := range page.Items {
				if !yield(d, nil) {
					return
				}
			}
			if page.Next == "" {
				return
			}
			query.Set("cursor", page.Next)
		}
	}
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}

// resumeBundle downloads a release bundle into path, continuing a partial
// file with Range and If-Range so a changed bundle restarts from zero.
func resumeBundle(ctx context.Context, source agentClient, name, version, destination, path, etag string) (string, error) {
	have := int64(0)
	if info, err := os.Stat(path); err == nil && etag != "" {
		have = info.Size()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", source.base+"/api/v1/releases/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/bundle?"+url.Values{"destination": {destination}}.Encode(), nil)
	if err != nil {
		return etag, err
	}
	req.Header.Set("Authorization", "Bearer "+source.token)
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
		req.Header.Set("If-Range", etag)
	}
	response, err := source.client.Do(req)
	if err != nil {
		return etag, err
	}
	defer response.Body.Close()
	flags := os.O_CREATE | os.O_WRONLY
	switch response.StatusCode {
	case http.StatusPartialContent:
		flags |= os.O_APPEND
	case http.StatusOK:
		flags |= os.O_TRUNC
	default:
		return etag, fmt.Errorf("the source answered HTTP %d", response.StatusCode)
	}
	etag = response.Header.Get("ETag")
	file, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return etag, err
	}
	_, err = io.Copy(file, io.LimitReader(response.Body, 64<<30))
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return etag, err
	}
	// The ETag is the bundle's SHA-256: the assembled file must match it.
	raw, err := os.Open(path)
	if err != nil {
		return etag, err
	}
	defer raw.Close()
	h := crypt.SHA256()
	if _, err := io.Copy(h, raw); err != nil {
		return etag, err
	}
	if `"`+hex.EncodeToString(h.Sum(nil))+`"` != etag {
		os.Remove(path)
		return "", errors.New("the assembled bundle does not match the source's digest; it will be downloaded again")
	}
	return etag, nil
}

// retireOnEdge deletes one imported file through the edge's lifecycle API.
func retireOnEdge(ctx context.Context, edge agentClient, repo, filePath, digest, reason string) error {
	raw, status, err := edge.do(ctx, "GET", "/api/v1/repositories/"+url.PathEscape(repo)+"/artifacts/lifecycle?"+url.Values{"path": {filePath}}.Encode(), nil, 1<<20)
	if err != nil || status != 200 {
		return fmt.Errorf("cannot read its lifecycle state (HTTP %d)", status)
	}
	var state store.ArtifactState
	if json.Unmarshal(raw, &state) != nil {
		return errors.New("unreadable lifecycle state")
	}
	if state.Deleted {
		return nil
	}
	request, _ := json.Marshal(store.ArtifactStateRequest{Path: filePath, Digest: digest, Action: "delete", ExpectedRevision: state.Revision, Reason: reason})
	body, status, err := edge.doKeyed(ctx, "PUT", "/api/v1/repositories/"+url.PathEscape(repo)+"/artifacts/lifecycle", request, "edge-retire-"+crypt.Digest([]byte(repo + "/" + filePath + digest))[:32])
	if err != nil || status != 200 {
		return fmt.Errorf("HTTP %d %s", status, bytes.TrimSpace(body))
	}
	return nil
}

// doKeyed sends a JSON mutation with a stable idempotency key, so a retried
// pass replays the original result instead of repeating it.
func (a agentClient) doKeyed(ctx context.Context, method, path string, body []byte, key string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	response, err := a.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return raw, response.StatusCode, nil
}
