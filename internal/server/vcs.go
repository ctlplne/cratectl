// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vcs"
)

// vcsRepository serves a VCS repository (ADR 0152) at /vcs/REPO/NAME.git:
// stock git pushes release tags to a hosted repository over the smart HTTP
// protocol, and reads every repository over the dumb HTTP protocol.
func (s *Server) vcsRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	r = r.WithContext(ctx)
	name, rest, ok := vcs.Split(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	if rest == "git-receive-pack" || (rest == "info/refs" && r.URL.Query().Get("service") == "git-receive-pack") {
		if repo.Mode != "hosted" {
			fail(w, 403, "read_only_repository", "Push release tags to a hosted VCS repository.")
			return
		}
		if repo.Settings.Replication != nil {
			fail(w, 405, "read_only_replica", "A replica takes content only from its replication source; push to the source repository.")
			return
		}
		if rest == "git-receive-pack" {
			// The router has authorized this POST as a write.
			s.vcsReceivePack(w, r, i, repo, name)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the push advertisement with GET.")
			return
		}
		// A push begins with this GET, so it is authorized as a write.
		if !i.CanWrite() {
			fail(w, 403, "forbidden", "A repository writer or administrator token is required to push.")
			return
		}
		if err := s.DB.AuthorizeWrite(ctx, i, repo.Name); err != nil {
			respondErr(w, err)
			return
		}
		tags, err := s.DB.VCSTags(ctx, i, repo.Name, name, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		refs := make([]vcs.AdvertisedRef, 0, len(tags))
		for _, t := range tags {
			refs = append(refs, vcs.AdvertisedRef{Name: "refs/tags/" + t.Tag, ID: t.ObjectID})
		}
		w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(vcs.ReceivePackAdvertisement(refs))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "git reads this repository with GET; push release tags with git push.")
		return
	}
	switch repo.Mode {
	case "hosted":
		s.vcsHosted(w, r, i, repo, name, rest)
	case "proxy":
		s.vcsProxy(w, r, i, repo, name, rest)
	case "group":
		s.vcsGroup(w, r, i, repo, name, rest)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func vcsText(w http.ResponseWriter, r *http.Request, body string) {
	// Served as the dumb protocol's plain files; git falls back from the
	// smart protocol on the content type.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "", time.Time{}, strings.NewReader(body))
}

// vcsHostedRefs lists consumable tags, with refs/heads/main at the newest.
func vcsHostedRefs(tags []store.VCSTag) []vcs.AdvertisedRef {
	refs := []vcs.AdvertisedRef{}
	newest := -1
	for n, t := range tags {
		refs = append(refs, vcs.AdvertisedRef{Name: "refs/tags/" + t.Tag, ID: t.ObjectID, Peeled: t.Commit})
		if newest < 0 || t.Created.After(tags[newest].Created) || (t.Created.Equal(tags[newest].Created) && t.Tag > tags[newest].Tag) {
			newest = n
		}
	}
	if newest >= 0 {
		refs = append(refs, vcs.AdvertisedRef{Name: "refs/heads/main", ID: tags[newest].Commit})
	}
	sort.Slice(refs, func(a, b int) bool { return refs[a].Name < refs[b].Name })
	return refs
}

func (s *Server) vcsHosted(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name, rest string) {
	ctx := r.Context()
	if _, ok := vcs.ObjectID(rest); ok {
		resolved, err := s.resolve(ctx, i, repo, name+".git/"+rest, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	switch rest {
	case "info/refs", "HEAD":
		tags, err := s.DB.VCSTags(ctx, i, repo.Name, name, true)
		if err != nil {
			respondErr(w, err)
			return
		}
		if len(tags) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		if rest == "HEAD" {
			vcsText(w, r, "ref: refs/heads/main\n")
			return
		}
		vcsText(w, r, vcs.DumbRefs(vcsHostedRefs(tags)))
	case "objects/info/packs":
		vcsText(w, r, "")
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// vcsObjectArtifact stores one object as a loose object and returns its
// reference.
func (s *Server) vcsObjectArtifact(ctx context.Context, i store.Identity, name string, o vcs.Object) (store.Artifact, blob.Object, error) {
	id, loose := vcs.Encode(o.Kind, o.Content)
	if id != o.ID {
		return store.Artifact{}, blob.Object{}, vcs.ErrInvalid
	}
	stored, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(loose), "", int64(len(loose)))
	if err != nil {
		return store.Artifact{}, blob.Object{}, err
	}
	metadata, _ := json.Marshal(store.VCSResource{Kind: "object", Repository: name, ObjectID: id, ObjectType: o.Kind, Validated: true})
	return store.Artifact{Path: vcs.ObjectPath(name, id), Digest: stored.Digest, Size: stored.Size, MediaType: store.VCSObjectMedia, Metadata: metadata}, stored, nil
}

// vcsReadObject reads a stored object, or reports vcs.ErrMissing.
func (s *Server) vcsReadObject(ctx context.Context, i store.Identity, repo, name, id string) (string, []byte, error) {
	a, err := s.DB.Artifact(ctx, i, repo, vcs.ObjectPath(name, id))
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDeleted) {
		return "", nil, vcs.ErrMissing
	}
	if err != nil {
		return "", nil, err
	}
	raw, err := s.readArtifactBytes(ctx, i, a, vcs.MaxObjectBytes+1<<20)
	if err != nil {
		return "", nil, err
	}
	kind, content, err := vcs.Decode(raw)
	if err != nil {
		return "", nil, err
	}
	if vcsID, _ := vcs.Encode(kind, content); vcsID != id {
		return "", nil, vcs.ErrInvalid
	}
	return kind, content, nil
}

// vcsReceivePack takes a push. Each tag is a new, immutable release; the
// objects it reaches must be in the pack or already stored. Branches,
// deletions and moved tags are refused per ref, or as a whole when the
// client asks for an atomic push.
func (s *Server) vcsReceivePack(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name string) {
	ctx := r.Context()
	if r.Header.Get("Content-Type") != "application/x-git-receive-pack-request" {
		fail(w, 415, "unsupported_media_type", "Push with stock git over smart HTTP.")
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, vcs.MaxPackBytes+1<<20)
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			fail(w, 400, "invalid_git_push", "Push with stock git over smart HTTP.")
			return
		}
		body = io.LimitReader(gz, vcs.MaxPackBytes+1<<20)
	}
	commands, caps, err := vcs.ReadCommands(body)
	if err != nil {
		fail(w, 400, "invalid_git_push", "Push with stock git over smart HTTP.")
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	if len(commands) == 0 {
		// git probes a large push's credentials with an empty request.
		w.WriteHeader(http.StatusOK)
		return
	}
	existing := map[string]string{}
	tags, err := s.DB.VCSTags(ctx, i, repo.Name, name, false)
	if err != nil {
		respondErr(w, err)
		return
	}
	for _, t := range tags {
		existing[t.Tag] = t.ObjectID
	}
	statuses := make([]vcs.RefStatus, len(commands))
	candidates := []int{}
	for n, c := range commands {
		statuses[n].Ref = c.Ref
		tag, isTag := strings.CutPrefix(c.Ref, "refs/tags/")
		switch {
		case !isTag:
			statuses[n].Error = "only release tags (refs/tags/*) can be pushed"
		case !vcs.ValidTag(tag):
			statuses[n].Error = "invalid tag name"
		case c.New == vcs.ZeroID:
			statuses[n].Error = "tags are retired with the lifecycle API, not deleted"
		case existing[tag] == c.New:
		case existing[tag] != "":
			statuses[n].Error = "tag already exists; tags are immutable"
		case c.Old != vcs.ZeroID:
			statuses[n].Error = "stale old value"
		default:
			candidates = append(candidates, n)
		}
	}
	refused := func() bool {
		for _, st := range statuses {
			if st.Error != "" {
				return true
			}
		}
		return false
	}
	report := func(unpack string) {
		if caps["atomic"] && refused() {
			for n := range statuses {
				if statuses[n].Error == "" {
					statuses[n].Error = "atomic push failed"
				}
			}
		}
		if caps["report-status"] {
			w.Write(vcs.ReportStatus(unpack, statuses))
		}
	}
	// An atomic push with any refused ref records nothing.
	if len(candidates) == 0 || caps["atomic"] && refused() {
		io.Copy(io.Discard, body)
		report("")
		return
	}
	nodes := map[string]vcs.Node{}
	stored := map[string]store.Artifact{}
	_, err = vcs.ReadPack(body, "", func(id string) (string, []byte, error) {
		return s.vcsReadObject(ctx, i, repo.Name, name, id)
	}, func(o vcs.Object) error {
		links, err := vcs.Links(o.Kind, o.Content)
		if err != nil {
			return err
		}
		a, _, err := s.vcsObjectArtifact(ctx, i, name, o)
		if err != nil {
			return err
		}
		nodes[o.ID] = vcs.Node{Kind: o.Kind, Links: links}
		stored[o.ID] = a
		return nil
	})
	if err != nil {
		reason := "the pack could not be read"
		if blob.IsFull(err) {
			reason = diskFullReason
		} else if errors.Is(err, vcs.ErrInvalid) {
			reason = strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\n", ": "), vcs.ErrInvalid.Error()+": ", "")
		}
		for _, n := range candidates {
			statuses[n].Error = "unpacker error"
		}
		report(reason)
		return
	}
	kinds := func(ids []string) (map[string]string, error) {
		return s.DB.VCSObjectKinds(ctx, i, repo.Name, name, ids)
	}
	reach := map[string]bool{}
	tagArtifacts := []store.Artifact{}
	accepted := []int{}
	for _, n := range candidates {
		c := commands[n]
		reached, err := vcs.Connected([]string{c.New}, nodes, kinds)
		if err != nil {
			statuses[n].Error = "the tag's objects are incomplete or invalid"
			continue
		}
		kind, commit, err := s.vcsPeel(ctx, i, repo.Name, name, c.New, nodes, stored)
		if err != nil {
			statuses[n].Error = "a release tag must name a commit"
			continue
		}
		tag := strings.TrimPrefix(c.Ref, "refs/tags/")
		content := []byte(c.New + "\n")
		object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(content), "", int64(len(content)))
		if err != nil {
			statuses[n].Error = "the tag could not be stored"
			if blob.IsFull(err) {
				statuses[n].Error = diskFullReason
			}
			continue
		}
		metadata, _ := json.Marshal(store.VCSResource{Kind: "tag", Repository: name, ObjectID: c.New, ObjectType: kind, Tag: tag, Commit: commit, Validated: true})
		tagArtifacts = append(tagArtifacts, store.Artifact{Path: vcs.TagPath(name, tag), Digest: object.Digest, Size: object.Size, MediaType: store.VCSRefMedia, Metadata: metadata})
		accepted = append(accepted, n)
		for id := range reached {
			reach[id] = true
		}
	}
	if caps["atomic"] && refused() {
		report("")
		return
	}
	if len(tagArtifacts) > 0 {
		objects := make([]store.Artifact, 0, len(reach))
		for id := range reach {
			objects = append(objects, stored[id])
		}
		sort.Slice(objects, func(a, b int) bool { return objects[a].Path < objects[b].Path })
		if err := s.DB.PublishVCS(ctx, i, repo.Name, name, objects, tagArtifacts); err != nil {
			reason := "the push could not be recorded"
			switch {
			case errors.Is(err, store.ErrQuotaExceeded):
				reason = "the repository is at its quota; nothing was stored"
			case errors.Is(err, store.ErrQueueFull):
				reason = "the queue of checks is full; push again later"
			case errors.Is(err, store.ErrConflict):
				reason = "a tag already exists with other content"
			case errors.Is(err, store.ErrDenied), errors.Is(err, store.ErrNotFound):
				reason = "push refused"
			case errors.Is(err, store.ErrDeleted):
				reason = "a retired object or tag cannot be pushed again"
			}
			for _, n := range accepted {
				statuses[n].Error = reason
			}
		}
	}
	report("")
}

// vcsPeel follows a tag target to its commit.
func (s *Server) vcsPeel(ctx context.Context, i store.Identity, repo, name, id string, nodes map[string]vcs.Node, stored map[string]store.Artifact) (string, string, error) {
	first := ""
	for depth := 0; depth < 8; depth++ {
		var kind string
		var target string
		if node, ok := nodes[id]; ok {
			kind = node.Kind
			if kind == "tag" {
				target = node.Links[0].ID
			}
		} else {
			k, content, err := s.vcsReadObject(ctx, i, repo, name, id)
			if err != nil {
				return "", "", err
			}
			kind = k
			if kind == "tag" {
				if target, _, err = vcs.TagTarget(content); err != nil {
					return "", "", err
				}
			}
		}
		if first == "" {
			first = kind
		}
		switch kind {
		case "commit":
			return first, id, nil
		case "tag":
			id = target
		default:
			return "", "", vcs.ErrInvalid
		}
	}
	return "", "", vcs.ErrInvalid
}

type vcsFetchKey struct{}

type vcsFetch struct {
	want  string
	haves []string
}

// vcsUpstreamRefs reads a proxied repository's cached branches and tags,
// with the cache outcome (hit, filled, revalidated or stale).
func (s *Server) vcsUpstreamRefs(ctx context.Context, i store.Identity, repo store.Repository, name string, force bool) (vcs.Advertisement, string, error) {
	var adv vcs.Advertisement
	resolved, err := s.resolveProxy(ctx, i, repo, vcs.RefsPath(name), force)
	if err != nil {
		return adv, "", err
	}
	raw, err := s.readArtifactBytes(ctx, i, resolved.artifact, 4<<20)
	if err != nil {
		return adv, "", err
	}
	if json.Unmarshal(raw, &adv) != nil {
		return adv, "", store.ErrConflict
	}
	return adv, resolved.cache, nil
}

// vcsProxy serves a read-only mirror of upstream git repositories reached
// over the smart HTTP protocol (GitHub, GitLab or any git server): their
// branches and tags under the cache policy, and each requested ref's
// objects, fetched once as a complete pack, checked and kept.
func (s *Server) vcsProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name, rest string) {
	ctx := r.Context()
	if id, ok := vcs.ObjectID(rest); ok {
		p := vcs.ObjectPath(name, id)
		// Objects are immutable: a mirrored one is served as stored.
		if a, err := s.DB.Artifact(ctx, i, repo.Name, p); err == nil {
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: repo})
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			respondErr(w, err)
			return
		}
		adv, _, err := s.vcsUpstreamRefs(ctx, i, repo, name, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		fetch := vcsFetch{}
		tips := []string{}
		for _, ref := range adv.Refs {
			if ref.ID == id || ref.Peeled == id {
				fetch.want = ref.ID
			}
			tips = append(tips, ref.ID)
		}
		if fetch.want == "" {
			// Only objects a current ref reaches are fetched.
			respondErr(w, store.ErrNotFound)
			return
		}
		held, err := s.DB.VCSObjectKinds(ctx, i, repo.Name, name, tips)
		if err != nil {
			respondErr(w, err)
			return
		}
		for tip := range held {
			if len(fetch.haves) < 256 {
				fetch.haves = append(fetch.haves, tip)
			}
		}
		sort.Strings(fetch.haves)
		// A concurrent fill may have stored this object since the check
		// above, with a tip that reaches it; the haves now name that tip, so
		// the upstream would leave the object out of the pack. A fill stores
		// a tip with everything it reaches, so the object is held: serve it.
		if a, err := s.DB.Artifact(ctx, i, repo.Name, p); err == nil {
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: repo})
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			respondErr(w, err)
			return
		}
		resolved, err := s.resolveProxy(context.WithValue(ctx, vcsFetchKey{}, fetch), i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	switch rest {
	case "info/refs", "HEAD":
		adv, cache, err := s.vcsUpstreamRefs(ctx, i, repo, name, forceRefresh(r))
		if err != nil {
			respondErr(w, err)
			return
		}
		if cache != "" {
			w.Header().Set("X-Cratectl-Cache", cache)
		}
		if len(adv.Refs) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		if rest == "HEAD" {
			if adv.Head == "" {
				respondErr(w, store.ErrNotFound)
				return
			}
			vcsText(w, r, "ref: "+adv.Head+"\n")
			return
		}
		vcsText(w, r, vcs.DumbRefs(adv.Refs))
	case "objects/info/packs":
		vcsText(w, r, "")
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func (s *Server) fillVCSProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchVCSProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchVCSProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	name, rest, ok := vcs.Split(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	if rest == "info/refs" {
		response, err := endpoint.GitRefs(ctx, name+".git")
		if err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return puppetRetrievalStatus(response, repo, lease)
		}
		result := store.RetrievalResult{Status: http.StatusOK, StaleSeconds: repo.Settings.Cache.StaleSeconds}
		if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
			return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
		}
		// Only the smart protocol is mirrored.
		if !cargoIdentityEncoding(response) || response.Header.Get("Content-Type") != "application/x-git-upload-pack-advertisement" {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		adv, err := vcs.ParseUploadPackAdvertisement(io.LimitReader(response.Body, 16<<20))
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		raw, _ := json.Marshal(adv)
		object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
		if err != nil {
			result.Failure = "upstream_transfer_failure"
			return result
		}
		result.Object, result.MediaType = &object, store.VCSRefsMedia
		return result
	}
	id, isObject := vcs.ObjectID(rest)
	fetch, wanted := ctx.Value(vcsFetchKey{}).(vcsFetch)
	if !isObject || !wanted {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	response, err := endpoint.GitUploadPack(ctx, name+".git", vcs.UploadPackRequest(fetch.want, fetch.haves))
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK, FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if !cargoIdentityEncoding(response) || response.Header.Get("Content-Type") != "application/x-git-upload-pack-result" {
		result.Failure = "upstream_metadata_invalid"
		return result
	}
	in := bufio.NewReaderSize(io.LimitReader(response.Body, vcs.MaxPackBytes+1<<20), 64<<10)
	if err := vcs.SkipNegotiation(in); err != nil {
		result.Failure = "upstream_metadata_invalid"
		return result
	}
	nodes := map[string]vcs.Node{}
	artifacts := map[string]store.Artifact{}
	objects := map[string]blob.Object{}
	// The request asked for no thin pack: every delta's base is in it.
	if _, err := vcs.ReadPack(in, "", nil, func(o vcs.Object) error {
		links, err := vcs.Links(o.Kind, o.Content)
		if err != nil {
			return err
		}
		a, object, err := s.vcsObjectArtifact(ctx, i, name, o)
		if err != nil {
			return err
		}
		nodes[o.ID], artifacts[o.ID], objects[o.ID] = vcs.Node{Kind: o.Kind, Links: links}, a, object
		return nil
	}); err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	reached, err := vcs.Connected([]string{fetch.want}, nodes, func(ids []string) (map[string]string, error) {
		return s.DB.VCSObjectKinds(ctx, i, repo.Name, name, ids)
	})
	if err != nil || !reached[id] {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	main, object := artifacts[id], objects[id]
	siblings := make([]store.Artifact, 0, len(reached))
	for other := range reached {
		if other != id {
			siblings = append(siblings, artifacts[other])
		}
	}
	sort.Slice(siblings, func(a, b int) bool { return siblings[a].Path < siblings[b].Path })
	result.Object, result.MediaType, result.Metadata = &object, store.VCSObjectMedia, main.Metadata
	result.VCS = &store.VCSMirror{Objects: siblings}
	return result
}

// vcsGroup serves a VCS group: each repository resolves from the first
// member holding it, under that member's grants. A hosted member holding any
// tag of the repository owns it even while none of its tags is consumable:
// a denied, unreviewed or retired tag still retains the repository, so a
// lower member never substitutes its own copy (ADR 0094).
func (s *Server) vcsGroup(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name, rest string) {
	ctx := r.Context()
	for _, member := range repo.Settings.Members {
		owner, err := s.DB.Repository(ctx, i, member)
		if err != nil || owner.Format != store.VCSFormat || owner.Mode == "group" {
			continue
		}
		switch owner.Mode {
		case "hosted":
			if !vcs.ValidName(name) {
				continue
			}
			if held, err := s.DB.Retains(ctx, i, member, name+".git/refs/tags/", store.VCSRefMedia); err != nil || !held {
				continue
			}
			s.vcsHosted(w, r, i, owner, name, rest)
			return
		case "proxy":
			if adv, _, err := s.vcsUpstreamRefs(ctx, i, owner, name, false); err != nil || len(adv.Refs) == 0 {
				continue
			}
			s.vcsProxy(w, r, i, owner, name, rest)
			return
		}
	}
	respondErr(w, store.ErrNotFound)
}

// replicationDeriveVCS re-validates a replicated VCS file. Objects are
// checked against their names; a tag's reference must name the object its
// source metadata records.
func (s *Server) replicationDeriveVCS(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	raw, err := io.ReadAll(io.LimitReader(file, vcs.MaxObjectBytes+1<<20))
	file.Close()
	if err != nil {
		return "upstream_integrity_failure"
	}
	name, rest, ok := vcs.Split(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	if id, isObject := vcs.ObjectID(rest); isObject {
		kind, err := vcs.Check(id, raw)
		if err != nil {
			return "upstream_metadata_invalid"
		}
		e.Metadata, _ = json.Marshal(store.VCSResource{Kind: "object", Repository: name, ObjectID: id, ObjectType: kind, Validated: true})
		e.MediaType = store.VCSObjectMedia
		return ""
	}
	tag, isTag := vcs.TagName(rest)
	var m store.VCSResource
	if !isTag || json.Unmarshal(e.Metadata, &m) != nil || string(raw) != m.ObjectID+"\n" {
		return "upstream_metadata_invalid"
	}
	derived := store.VCSResource{Kind: "tag", Repository: name, ObjectID: m.ObjectID, ObjectType: m.ObjectType, Tag: tag, Commit: m.Commit, Validated: true}
	e.Metadata, _ = json.Marshal(derived)
	e.MediaType = store.VCSRefMedia
	if store.ValidateVCSArtifact(store.Artifact{Path: e.Path, Digest: object.Digest, Size: object.Size, MediaType: e.MediaType, Metadata: e.Metadata}) != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}
