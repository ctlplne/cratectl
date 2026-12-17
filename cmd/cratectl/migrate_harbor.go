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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// migrate-harbor (ADR 0150) copies container images and OCI artifacts from
// Harbor projects into cratectl OCI repositories. plan inventories the
// mapped projects through Harbor's API; sync copies every artifact's
// manifest (recursively for indexes) and blobs through the registry API,
// verifying each digest, applies its tags and checkpoints progress; verify
// checks that every tag resolves to the same digest at cratectl; cutover and
// rollback switch Harbor's read-only mode only with --authorize-source-change.

const harborManifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

var harborDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type harborSource struct {
	base, user, password string
	client               *http.Client
	tokens               map[string]string
}

type harborArtifact struct {
	Project    string   `json:"project"`
	Repository string   `json:"repository"`
	Image      string   `json:"image"`
	Target     string   `json:"target"`
	Digest     string   `json:"digest"`
	MediaType  string   `json:"media_type"`
	Size       int64    `json:"size"`
	Tags       []string `json:"tags"`
	Action     string   `json:"action"`
}

func (h *harborSource) api(ctx context.Context, p string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", h.base+p, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(h.user, h.password)
	req.Header.Set("Accept", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Harbor answered HTTP %d for %s", res.StatusCode, strings.SplitN(p, "?", 2)[0])
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
}

func (h *harborSource) token(ctx context.Context, repository string) (string, error) {
	if t, ok := h.tokens[repository]; ok {
		return t, nil
	}
	q := url.Values{"service": {"harbor-registry"}, "scope": {"repository:" + repository + ":pull"}}
	var out struct {
		Token string `json:"token"`
	}
	if err := h.api(ctx, "/service/token?"+q.Encode(), &out); err != nil || out.Token == "" {
		return "", errors.New("cannot obtain a Harbor registry token for " + repository)
	}
	h.tokens[repository] = out.Token
	return out.Token, nil
}

func (h *harborSource) registry(ctx context.Context, repository, kind, ref string) (*http.Response, error) {
	token, err := h.token(ctx, repository)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", h.base+"/v2/"+repository+"/"+kind+"/"+ref, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if kind == "manifests" {
		req.Header.Set("Accept", harborManifestAccept)
	}
	res, err := h.client.Do(req)
	if err == nil && res.StatusCode != 200 {
		res.Body.Close()
		return nil, fmt.Errorf("Harbor's registry answered HTTP %d for %s %s", res.StatusCode, kind, ref)
	}
	return res, err
}

// inventory lists every artifact of the mapped projects.
func (h *harborSource) inventory(ctx context.Context, mappings map[string]string) ([]harborArtifact, error) {
	out := []harborArtifact{}
	projects := make([]string, 0, len(mappings))
	for p := range mappings {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, project := range projects {
		for page := 1; ; page++ {
			var repos []struct {
				Name string `json:"name"`
			}
			if err := h.api(ctx, fmt.Sprintf("/api/v2.0/projects/%s/repositories?page=%d&page_size=100", url.PathEscape(project), page), &repos); err != nil {
				return nil, err
			}
			for _, repo := range repos {
				image := strings.TrimPrefix(repo.Name, project+"/")
				encoded := url.PathEscape(url.PathEscape(image))
				for apage := 1; ; apage++ {
					var artifacts []struct {
						Digest    string `json:"digest"`
						MediaType string `json:"manifest_media_type"`
						Size      int64  `json:"size"`
						Tags      []struct {
							Name string `json:"name"`
						} `json:"tags"`
					}
					if err := h.api(ctx, fmt.Sprintf("/api/v2.0/projects/%s/repositories/%s/artifacts?with_tag=true&page=%d&page_size=100", url.PathEscape(project), encoded, apage), &artifacts); err != nil {
						return nil, err
					}
					for _, a := range artifacts {
						if !harborDigest.MatchString(a.Digest) {
							return nil, errors.New("Harbor listed an artifact without a sha256 digest")
						}
						entry := harborArtifact{Project: project, Repository: repo.Name, Image: image, Target: mappings[project], Digest: a.Digest, MediaType: a.MediaType, Size: a.Size, Tags: []string{}}
						for _, t := range a.Tags {
							entry.Tags = append(entry.Tags, t.Name)
						}
						sort.Strings(entry.Tags)
						out = append(out, entry)
					}
					if len(artifacts) < 100 {
						break
					}
				}
			}
			if len(repos) < 100 || page > 1000 {
				break
			}
		}
	}
	return out, nil
}

// harborTarget is the cratectl OCI side.
type harborTarget struct{ agentClient }

func (t harborTarget) head(ctx context.Context, repo, image, kind, ref string) (string, int) {
	req, _ := http.NewRequestWithContext(ctx, "HEAD", t.base+"/v2/"+repo+"/"+image+"/"+kind+"/"+ref, nil)
	req.Header.Set("Authorization", "Bearer "+t.token)
	if kind == "manifests" {
		req.Header.Set("Accept", harborManifestAccept)
	}
	res, err := t.client.Do(req)
	if err != nil {
		return "", 0
	}
	res.Body.Close()
	return res.Header.Get("Docker-Content-Digest"), res.StatusCode
}

func (t harborTarget) putManifest(ctx context.Context, repo, image, ref, media string, body []byte) error {
	req, _ := http.NewRequestWithContext(ctx, "PUT", t.base+"/v2/"+repo+"/"+image+"/manifests/"+ref, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+t.token)
	req.Header.Set("Content-Type", media)
	res, err := t.client.Do(req)
	if err != nil {
		return err
	}
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
	res.Body.Close()
	if res.StatusCode != 201 && res.StatusCode != 200 {
		return fmt.Errorf("cratectl answered HTTP %d for manifest %s: %s", res.StatusCode, ref, bytes.TrimSpace(msg))
	}
	return nil
}

func (t harborTarget) putBlob(ctx context.Context, repo, image, digest string, size int64, body io.Reader) error {
	req, _ := http.NewRequestWithContext(ctx, "POST", t.base+"/v2/"+repo+"/"+image+"/blobs/uploads/", nil)
	req.Header.Set("Authorization", "Bearer "+t.token)
	res, err := t.client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	location := res.Header.Get("Location")
	if res.StatusCode != 202 || location == "" {
		return fmt.Errorf("cratectl refused an upload session (HTTP %d)", res.StatusCode)
	}
	u, err := url.Parse(location)
	if err != nil {
		return err
	}
	q := u.Query()
	q.Set("digest", digest)
	u.RawQuery = q.Encode()
	target := u.String()
	if !u.IsAbs() {
		target = t.base + u.RequestURI()
	}
	put, _ := http.NewRequestWithContext(ctx, "PUT", target, body)
	put.Header.Set("Authorization", "Bearer "+t.token)
	put.Header.Set("Content-Type", "application/octet-stream")
	put.ContentLength = size
	res, err = t.client.Do(put)
	if err != nil {
		return err
	}
	msg, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
	res.Body.Close()
	if res.StatusCode != 201 {
		return fmt.Errorf("cratectl answered HTTP %d for blob %s: %s", res.StatusCode, digest, bytes.TrimSpace(msg))
	}
	return nil
}

// manifestSource reads manifests and blobs from a source registry: Harbor's,
// or the registry API Nexus serves for a Docker repository.
type manifestSource interface {
	registry(ctx context.Context, repository, kind, ref string) (*http.Response, error)
}

// copyManifest copies one manifest, its children and blobs, verifying each
// digest, and returns the manifest's media type and bytes.
func copyManifest(ctx context.Context, h manifestSource, t harborTarget, a harborArtifact, digest string, depth int) (string, []byte, error) {
	if depth > 4 {
		return "", nil, errors.New("manifest nesting is too deep")
	}
	res, err := h.registry(ctx, a.Repository, "manifests", digest)
	if err != nil {
		return "", nil, err
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	media := strings.TrimSpace(strings.SplitN(res.Header.Get("Content-Type"), ";", 2)[0])
	res.Body.Close()
	if err != nil || "sha256:"+crypt.Digest(body) != digest {
		return "", nil, fmt.Errorf("the manifest %s does not match its digest", digest)
	}
	var m struct {
		MediaType string `json:"mediaType"`
		Config    struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"layers"`
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if json.Unmarshal(body, &m) != nil {
		return "", nil, errors.New("unreadable manifest " + digest)
	}
	if m.MediaType != "" {
		media = m.MediaType
	}
	for _, child := range m.Manifests {
		if !harborDigest.MatchString(child.Digest) {
			return "", nil, errors.New("an index names a child without a sha256 digest")
		}
		if _, status := t.head(ctx, a.Target, a.Image, "manifests", child.Digest); status == 200 {
			continue
		}
		if _, _, err := copyManifest(ctx, h, t, a, child.Digest, depth+1); err != nil {
			return "", nil, err
		}
	}
	blobs := append([]struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	}{}, m.Layers...)
	if m.Config.Digest != "" {
		blobs = append(blobs, m.Config)
	}
	for _, b := range blobs {
		if !harborDigest.MatchString(b.Digest) {
			return "", nil, errors.New("a manifest names a blob without a sha256 digest")
		}
		if _, status := t.head(ctx, a.Target, a.Image, "blobs", b.Digest); status == 200 {
			continue
		}
		res, err := h.registry(ctx, a.Repository, "blobs", b.Digest)
		if err != nil {
			return "", nil, err
		}
		h256 := crypt.SHA256()
		err = t.putBlob(ctx, a.Target, a.Image, b.Digest, b.Size, io.TeeReader(io.LimitReader(res.Body, b.Size+1), h256))
		res.Body.Close()
		if err != nil {
			return "", nil, err
		}
		if "sha256:"+hex.EncodeToString(h256.Sum(nil)) != b.Digest {
			return "", nil, fmt.Errorf("blob %s did not match its digest", b.Digest)
		}
	}
	if err := t.putManifest(ctx, a.Target, a.Image, digest, media, body); err != nil {
		return "", nil, err
	}
	return media, body, nil
}

func runMigrateHarbor(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("use migrate-harbor plan|sync|verify|cutover|rollback")
	}
	command := args[0]
	f := flag.NewFlagSet("migrate-harbor "+command, flag.ContinueOnError)
	source := f.String("source", "", "Harbor base URL")
	user := f.String("username", "admin", "Harbor user able to read the mapped projects")
	passwordFile := f.String("password-file", "", "private file with the Harbor password")
	configuration := f.String("config", "", "owner-private client JSON for cratectl")
	state := f.String("state", "", "private directory for the plan and checkpoint")
	authorize := f.Bool("authorize-source-change", false, "allow cutover or rollback to change Harbor's read-only mode")
	timeout := f.Duration("timeout", 2*time.Hour, "total time, at most 24h")
	var maps []string
	f.Func("map", "PROJECT=REPOSITORY: copy a Harbor project into a cratectl OCI repository", func(v string) error { maps = append(maps, v); return nil })
	named := map[string]string{}
	f.Func("grant", "MEMBER=ACTOR: translate a Harbor project member's role on mapped projects into grants for a cratectl actor; repeat per member", func(v string) error {
		member, actor, ok := strings.Cut(v, "=")
		if !ok || member == "" || strings.ContainsAny(member, "/?#") || !store.Name.MatchString(actor) || named[member] != "" {
			return fmt.Errorf("invalid or repeated grant %q; use MEMBER=ACTOR once per member", v)
		}
		named[member] = actor
		return nil
	})
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if *source == "" || *passwordFile == "" || *configuration == "" || *state == "" || len(maps) == 0 || *timeout <= 0 || *timeout > 24*time.Hour {
		return errors.New("supply source, password-file, config, state and --map PROJECT=REPOSITORY")
	}
	mappings := map[string]string{}
	for _, m := range maps {
		project, target, ok := strings.Cut(m, "=")
		if !ok || project == "" || strings.ContainsAny(project, "/?#") || !store.Name.MatchString(target) {
			return fmt.Errorf("invalid mapping %q", m)
		}
		mappings[project] = target
	}
	password, err := configfile.ReadBytes(*passwordFile, 1024, true)
	if err != nil {
		return errors.New("cannot read the Harbor password file")
	}
	if err := os.MkdirAll(*state, 0700); err != nil {
		return err
	}
	agent, closeAgent, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer closeAgent()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	h := &harborSource{base: strings.TrimRight(*source, "/"), user: *user, password: strings.TrimSpace(string(password)), client: &http.Client{Timeout: 30 * time.Minute}, tokens: map[string]string{}}
	t := harborTarget{agent}
	switch command {
	case "cutover", "rollback":
		if !*authorize {
			return errors.New("cutover and rollback change Harbor's read-only mode; add --authorize-source-change")
		}
		body, _ := json.Marshal(map[string]bool{"read_only": command == "cutover"})
		req, _ := http.NewRequestWithContext(ctx, "PUT", h.base+"/api/v2.0/configurations", bytes.NewReader(body))
		req.SetBasicAuth(h.user, h.password)
		req.Header.Set("Content-Type", "application/json")
		res, err := h.client.Do(req)
		if err != nil {
			return err
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("Harbor refused the read-only change (HTTP %d)", res.StatusCode)
		}
		record := map[string]any{"command": command, "harbor_read_only": command == "cutover", "at": time.Now().UTC()}
		if err := writeState(*state, command+".json", record); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(record)
	case "plan", "sync", "verify":
	default:
		return errors.New("use migrate-harbor plan|sync|verify|cutover|rollback")
	}
	inventory, err := h.inventory(ctx, mappings)
	if err != nil {
		return err
	}
	grants, untranslated, err := h.translateMembers(ctx, mappings, named)
	if err != nil {
		return err
	}
	plan := map[string]any{"source": h.base, "artifacts": len(inventory), "copy": 0, "skip": 0, "conflict": 0, "grants": grants, "untranslated_members": untranslated}
	for n := range inventory {
		a := &inventory[n]
		a.Action = "copy"
		if _, status := t.head(ctx, a.Target, a.Image, "manifests", a.Digest); status == 200 {
			a.Action = "skip"
		}
		for _, tag := range a.Tags {
			if digest, status := t.head(ctx, a.Target, a.Image, "manifests", tag); status == 200 && digest != a.Digest {
				a.Action = "conflict"
			}
		}
		plan[a.Action] = plan[a.Action].(int) + 1
	}
	plan["items"] = inventory
	switch command {
	case "plan":
		if err := writeState(*state, "plan.json", plan); err != nil {
			return err
		}
		delete(plan, "items")
		return json.NewEncoder(out).Encode(plan)
	case "sync":
		var checkpoint struct {
			Completed map[string]bool `json:"completed"`
		}
		checkpoint.Completed = map[string]bool{}
		if raw, err := os.ReadFile(filepath.Join(*state, "harbor-checkpoint.json")); err == nil && json.Unmarshal(raw, &checkpoint) != nil {
			return errors.New("the checkpoint is unreadable; inspect it before resuming")
		}
		copied, conflicts := 0, []string{}
		for _, a := range inventory {
			key := a.Target + "/" + a.Image + "@" + a.Digest
			if a.Action == "conflict" {
				conflicts = append(conflicts, key)
				continue
			}
			media, body := "", []byte(nil)
			if a.Action == "copy" || !checkpoint.Completed[key] {
				if media, body, err = copyManifest(ctx, h, t, a, a.Digest, 0); err != nil {
					return fmt.Errorf("copy %s: %w; the checkpoint records completed artifacts", key, err)
				}
				copied++
			}
			for _, tag := range a.Tags {
				if body == nil {
					if media, body, err = copyManifest(ctx, h, t, a, a.Digest, 0); err != nil {
						return err
					}
				}
				if err := t.putManifest(ctx, a.Target, a.Image, tag, media, body); err != nil {
					return err
				}
			}
			checkpoint.Completed[key] = true
			if err := writeState(*state, "harbor-checkpoint.json", checkpoint); err != nil {
				return err
			}
		}
		granted, err := applyGrants(ctx, agent, grants)
		if err != nil {
			return err
		}
		report := map[string]any{"copied": copied, "artifacts": len(inventory), "conflicts": conflicts, "grants": granted}
		if err := writeState(*state, "sync.json", report); err != nil {
			return err
		}
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return err
		}
		if len(conflicts) > 0 {
			return errors.New("conflicting tags were left unchanged; resolve them before cutover")
		}
		return nil
	default:
		mismatches := []string{}
		checked := 0
		for _, a := range inventory {
			refs := append([]string{a.Digest}, a.Tags...)
			for _, ref := range refs {
				digest, status := t.head(ctx, a.Target, a.Image, "manifests", ref)
				checked++
				if status != 200 || digest != a.Digest {
					mismatches = append(mismatches, a.Target+"/"+a.Image+":"+ref)
				}
			}
		}
		report := map[string]any{"checked": checked, "mismatches": mismatches, "complete": len(mismatches) == 0}
		if err := writeState(*state, "verify.json", report); err != nil {
			return err
		}
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return err
		}
		if len(mismatches) > 0 {
			return errors.New("verification found missing or different artifacts")
		}
		return nil
	}
}

// translateMembers turns each named member of a mapped Harbor project into a
// grant on its cratectl repository: guests and limited guests read;
// developers, maintainers and project administrators read and write.
// Administering the project itself, every member not named, robot accounts
// and names absent from the mapped projects are reported, never widened.
func (h *harborSource) translateMembers(ctx context.Context, mappings map[string]string, named map[string]string) ([]migrationGrant, []string, error) {
	grants, untranslated := []migrationGrant{}, []string{}
	if len(named) == 0 {
		return grants, untranslated, nil
	}
	projects := make([]string, 0, len(mappings))
	for project := range mappings {
		projects = append(projects, project)
	}
	sort.Strings(projects)
	seen := map[string]bool{}
	merged := map[[2]string]*migrationGrant{}
	order := [][2]string{}
	for _, project := range projects {
		for page := 1; ; page++ {
			var members []struct {
				EntityName string `json:"entity_name"`
				EntityType string `json:"entity_type"`
				RoleID     int    `json:"role_id"`
				RoleName   string `json:"role_name"`
			}
			if err := h.api(ctx, fmt.Sprintf("/api/v2.0/projects/%s/members?page=%d&page_size=100", url.PathEscape(project), page), &members); err != nil {
				return nil, nil, err
			}
			for _, m := range members {
				kind := map[string]string{"u": "user", "g": "group"}[m.EntityType]
				actor, ok := named[m.EntityName]
				if !ok {
					untranslated = append(untranslated, project+": "+kind+" "+m.EntityName+" ("+m.RoleName+") is not named with --grant")
					continue
				}
				seen[m.EntityName] = true
				write := false
				switch m.RoleID {
				case 3, 5:
				case 2, 4:
					write = true
				case 1:
					write = true
					untranslated = append(untranslated, project+": "+m.EntityName+" administers the project; repository administration stays with tenant administrators")
				default:
					untranslated = append(untranslated, project+": "+m.EntityName+" holds unknown role "+strconv.Itoa(m.RoleID))
					continue
				}
				key := [2]string{actor, mappings[project]}
				g := merged[key]
				if g == nil {
					g = &migrationGrant{Role: m.RoleName, Actor: actor, Source: project, Target: mappings[project], Read: true}
					merged[key] = g
					order = append(order, key)
				}
				g.Write = g.Write || write
			}
			if len(members) < 100 || page >= 100 {
				break
			}
		}
	}
	names := make([]string, 0, len(named))
	for name := range named {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !seen[name] {
			untranslated = append(untranslated, name+" is not a member of any mapped project")
		}
	}
	untranslated = append(untranslated, "robot accounts are not migrated; issue cratectl service tokens instead")
	for _, key := range order {
		grants = append(grants, *merged[key])
	}
	return grants, untranslated, nil
}
