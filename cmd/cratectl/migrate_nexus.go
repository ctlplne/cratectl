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
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// cratectl migrate-nexus moves hosted raw and Maven repositories from Nexus
// Repository into cratectl through Nexus's public REST API.
//
//	plan      inventories the source and the targets and writes a dry-run plan;
//	          it changes nothing anywhere.
//	sync      copies what the plan would copy, verifying every SHA-256, and
//	          records each completed asset in a checkpoint so an interrupted
//	          run resumes; rerunning copies only what is new (incremental).
//	verify    compares the complete source inventory with the targets.
//	cutover   with --authorize-source-change, after a clean verification,
//	          makes the source repositories read-only (write policy DENY).
//	rollback  with --authorize-source-change, restores the source write
//	          policies recorded at cutover.
//
// The source is changed only by cutover and rollback, and never a different
// repository than the explicit mapping names.

const (
	migrationPlanFormat = "cratectl-nexus-migration-plan-v1"
	maxAssetBytes       = 4 << 30
	nexusPageLimit      = 10000
)

type nexusSource struct {
	// roles maps operator-named source roles to cratectl actors (--grant).
	roles    map[string]string
	client   *http.Client
	base     string
	user     string
	password string
	// kind is "nexus" or "artifactory" (ADR 0137).
	kind string
	// frozen records that the operator froze an Artifactory OSS source by
	// hand, since its API cannot change repository state.
	frozen bool
}

func (n nexusSource) get(ctx context.Context, p string, limit int64) ([]byte, http.Header, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", n.base+p, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.SetBasicAuth(n.user, n.password)
	req.Header.Set("Accept", "application/json")
	response, err := n.client.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, response.Header, response.StatusCode, errors.New("source response exceeds its limit")
	}
	return raw, response.Header, response.StatusCode, nil
}

type nexusRepository struct {
	Name   string `json:"name"`
	Format string `json:"format"`
	Type   string `json:"type"`
}

type nexusAsset struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Modified string `json:"last_modified"`
	// Download is where the source serves the asset when that differs from
	// Path, as for a Pulp publication's RPM layout or a Python file name.
	Download string `json:"download_path,omitempty"`
}

type migrationMapping struct {
	Source       string `json:"source"`
	Target       string `json:"target"`
	SourceFormat string `json:"source_format"`
	SourceType   string `json:"source_type"`
	TargetFormat string `json:"target_format"`
	Supported    bool   `json:"supported"`
	Reason       string `json:"reason,omitempty"`
	Assets       int    `json:"assets"`
	Bytes        int64  `json:"bytes"`
	Copy         int    `json:"copy"`
	Skip         int    `json:"skip"`
	Conflicts    int    `json:"conflicts"`
	// Derived counts source metadata cratectl rebuilds from the files, such
	// as npm package documents and Python index pages.
	Derived int `json:"derived"`
	// Referenced counts Docker blobs, which are copied with the manifests
	// that name them.
	Referenced int `json:"referenced"`
}

type migrationAction struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Action string `json:"action"`
	// Format is the source format; TargetPath is where cratectl publishes
	// the file, which differs from Path for npm and Python.
	Format     string `json:"format,omitempty"`
	TargetPath string `json:"target_path,omitempty"`
	// Image and Tag name a Docker manifest; Present is the digest a target
	// tag points at when it differs from the source.
	Image   string `json:"image,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Present string `json:"present,omitempty"`
	// Download is the asset's source path when it differs from Path.
	Download string `json:"download_path,omitempty"`
}

type migrationPlan struct {
	Format       string             `json:"format"`
	GeneratedAt  time.Time          `json:"generated_at"`
	SourceURL    string             `json:"source_url"`
	SourceServer string             `json:"source_server"`
	Repositories []nexusRepository  `json:"source_repositories"`
	Roles        []string           `json:"source_roles"`
	Users        int                `json:"source_users"`
	Mappings     []migrationMapping `json:"mappings"`
	CopyBytes    int64              `json:"capacity_bytes"`
	Unsupported  []string           `json:"unsupported"`
	Actions      []migrationAction  `json:"actions"`
	// Grants are translated from the roles the operator named with --grant;
	// UntranslatedPrivileges lists every privilege of those roles that was
	// not translated.
	Grants                 []migrationGrant `json:"grants"`
	UntranslatedPrivileges []string         `json:"untranslated_privileges"`
	Cutover                string           `json:"cutover_procedure"`
	Recovery               string           `json:"recovery_procedure"`
	InventoryTook          string           `json:"inventory_duration"`
}

var nexusFormats = map[string]string{"raw": "generic", "maven2": "maven", "generic": "generic", "maven": "maven", "file": "generic", "npm": "npm", "pypi": "pypi", "docker": "oci", "rpm": "rpm", "python": "pypi", "container": "oci", "deb": "apt", "gem": "rubygems", "ansible": "ansible"}

// formatSources names the sources whose content of a format this importer
// reads: Nexus Repository's layout for npm, PyPI and Docker, and Pulp's
// content API for its own types (ADR 0200) and npm (ADR 0225). Any source
// reads a format not named here.
var formatSources = map[string]map[string]bool{
	"npm": {"nexus": true, "pulp": true}, "pypi": {"nexus": true}, "docker": {"nexus": true},
	"rpm": {"pulp": true}, "python": {"pulp": true}, "container": {"pulp": true}, "deb": {"pulp": true}, "gem": {"pulp": true},
	"ansible": {"pulp": true},
}

// unreadReason says why the importer does not read a source format. A Pulp
// Hugging Face repository only caches the Hub, so its cratectl counterpart
// is a proxy of the same Hub rather than a copy (ADR 0227).
func unreadReason(kind, format string) string {
	if kind == "pulp" && format == "hugging_face" {
		return "a Pulp Hugging Face repository caches the Hub; create a cratectl Hugging Face proxy of the same Hub instead of copying it"
	}
	return "the " + format + " format is not yet supported by this importer"
}

// readsFormat reports whether the importer reads a source format from a
// kind of source: a format with a cratectl counterpart, from the sources
// formatSources names for it, or from any source when it names none.
func readsFormat(kind, format string) bool {
	if nexusFormats[format] == "" {
		return false
	}
	sources := formatSources[format]
	return sources == nil || sources[kind]
}

func runMigrateNexus(args []string, out io.Writer) error { return runMigrate("nexus", args, out) }

// runMigrateArtifactory migrates hosted generic and Maven repositories from
// Artifactory (ADR 0137).
func runMigrateArtifactory(args []string, out io.Writer) error {
	return runMigrate("artifactory", args, out)
}

// runMigratePulp migrates file, RPM, Python and container repositories from
// Pulp 3 (ADR 0138, ADR 0200).
func runMigratePulp(args []string, out io.Writer) error { return runMigrate("pulp", args, out) }

func runMigrate(kind string, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("choose plan, sync, verify, cutover or rollback")
	}
	command := args[0]
	f := flag.NewFlagSet("migrate-"+kind+" "+command, flag.ContinueOnError)
	source := f.String("source", "", "source server base URL")
	user := f.String("source-user", "", "source user with read access (and repository administration for cutover)")
	passwordFile := f.String("source-password-file", "", "owner-private file holding the source password")
	frozen := f.Bool("source-frozen", false, "artifactory and pulp cutover and rollback: the operator froze writes by hand because the source cannot change repository state through its API")
	configuration := f.String("config", "", "owner-private cratectl client JSON for an administrator")
	state := f.String("state", "", "owner-private directory for the plan, checkpoint and reports")
	maxAssets := f.Int("max-assets", 0, "sync: stop after copying this many assets (0 copies all); the checkpoint resumes")
	authorize := f.Bool("authorize-source-change", false, "cutover and rollback: authorize changing the source repositories' write policy")
	roles := map[string]string{}
	f.Func("grant", "ROLE=ACTOR: translate a Nexus role's repository privileges on mapped repositories into grants for a cratectl actor; repeat per role", func(v string) error {
		role, actor, ok := strings.Cut(v, "=")
		if !ok || role == "" || strings.ContainsAny(role, "/?#") || !store.Name.MatchString(actor) || roles[role] != "" {
			return fmt.Errorf("invalid or repeated grant %q; use ROLE=ACTOR once per role", v)
		}
		roles[role] = actor
		return nil
	})
	timeout := f.Duration("timeout", 2*time.Hour, "total time, at most 72h")
	var mappings []string
	f.Func("map", "SOURCE=TARGET repository mapping; repeat for each repository", func(v string) error {
		mappings = append(mappings, v)
		return nil
	})
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || *source == "" || *user == "" || *passwordFile == "" || *configuration == "" || *state == "" || len(mappings) == 0 || *timeout <= 0 || *timeout > 72*time.Hour || *maxAssets < 0 {
		return errors.New("supply source, source-user, source-password-file, config, state and at least one --map SOURCE=TARGET")
	}
	pairs := [][2]string{}
	for _, m := range mappings {
		src, dst, ok := strings.Cut(m, "=")
		// Pulp names a pushed container repository by its image path, so a Pulp
		// source name may hold slashes; it is only ever matched and escaped.
		if !ok || src == "" || strings.ContainsAny(src, "?#\x00") || kind != "pulp" && strings.Contains(src, "/") || !store.Name.MatchString(dst) {
			return fmt.Errorf("invalid mapping %q; use SOURCE=TARGET with an existing cratectl repository name", m)
		}
		pairs = append(pairs, [2]string{src, dst})
	}
	u, err := url.Parse(*source)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("source must be an http(s) URL without credentials")
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			return errors.New("plain HTTP to the source is restricted to a literal loopback address")
		}
	}
	password, err := configfile.ReadBytes(*passwordFile, 1024, true)
	if err != nil {
		return err
	}
	if info, err := os.Stat(*state); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("state must be an existing owner-private directory (mode 0700)")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	nexus := nexusSource{client: &http.Client{Transport: transport, Timeout: 30 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: strings.TrimRight(*source, "/"), user: *user, password: strings.TrimSpace(string(password)), kind: kind, frozen: *frozen && (kind == "artifactory" || kind == "pulp"), roles: roles}
	target, closeTarget, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer closeTarget()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	switch command {
	case "plan":
		plan, err := buildMigrationPlan(ctx, nexus, target, pairs)
		if err != nil {
			return err
		}
		if err := writeState(*state, "plan.json", plan); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"plan": filepath.Join(*state, "plan.json"), "mappings": plan.Mappings, "capacity_bytes": plan.CopyBytes, "unsupported": plan.Unsupported,
			"grants": plan.Grants, "untranslated_privileges": plan.UntranslatedPrivileges, "changed": false})
	case "sync":
		return syncMigration(ctx, nexus, target, pairs, *state, *maxAssets, out)
	case "verify":
		report, err := verifyMigration(ctx, nexus, target, pairs)
		if err != nil {
			return err
		}
		if err := writeState(*state, "verification.json", report); err != nil {
			return err
		}
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return err
		}
		if !report["complete"].(bool) {
			return errors.New("verification found missing or different assets")
		}
		return nil
	case "cutover", "rollback":
		if !*authorize {
			return errors.New(command + " changes the source; pass --authorize-source-change to authorize it")
		}
		return switchSource(ctx, nexus, target, pairs, *state, command, out)
	}
	return errors.New("choose plan, sync, verify, cutover or rollback")
}

func writeState(dir, name string, value any) error {
	raw, err := json.MarshalIndent(value, "", " ")
	if err != nil {
		return err
	}
	temporary := filepath.Join(dir, "."+name+".tmp")
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(raw, '\n')); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(dir, name))
}

func sourceRepositories(ctx context.Context, n nexusSource) ([]nexusRepository, string, error) {
	if n.kind == "artifactory" {
		return artifactoryRepositories(ctx, n)
	}
	if n.kind == "pulp" {
		return pulpSourceRepositories(ctx, n)
	}
	raw, header, status, err := n.get(ctx, "/service/rest/v1/repositories", 16<<20)
	if err != nil || status != 200 {
		return nil, "", fmt.Errorf("cannot list source repositories (HTTP %d)", status)
	}
	var repos []nexusRepository
	if json.Unmarshal(raw, &repos) != nil {
		return nil, "", errors.New("unreadable source repository list")
	}
	return repos, header.Get("Server"), nil
}

func sourceAssets(ctx context.Context, n nexusSource, repo string) ([]nexusAsset, error) {
	if n.kind == "artifactory" {
		return artifactoryAssets(ctx, n, repo)
	}
	if n.kind == "pulp" {
		return pulpAssets(ctx, n, repo)
	}
	out := []nexusAsset{}
	token := ""
	for page := 0; ; page++ {
		if page >= nexusPageLimit {
			return nil, errors.New("source asset listing exceeds its page limit")
		}
		q := url.Values{"repository": {repo}}
		if token != "" {
			q.Set("continuationToken", token)
		}
		raw, _, status, err := n.get(ctx, "/service/rest/v1/assets?"+q.Encode(), 64<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list assets of %s (HTTP %d)", repo, status)
		}
		var listing struct {
			Items []struct {
				Path     string `json:"path"`
				FileSize int64  `json:"fileSize"`
				Modified string `json:"lastModified"`
				Checksum struct {
					SHA256 string `json:"sha256"`
				} `json:"checksum"`
			} `json:"items"`
			Continuation *string `json:"continuationToken"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, errors.New("unreadable source asset listing")
		}
		for _, item := range listing.Items {
			p := strings.TrimPrefix(item.Path, "/")
			out = append(out, nexusAsset{Path: p, Size: item.FileSize, SHA256: item.Checksum.SHA256, Modified: item.Modified})
		}
		if listing.Continuation == nil || *listing.Continuation == "" {
			break
		}
		token = *listing.Continuation
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// targetInventory lists a cratectl repository's paths and digests.
func targetInventory(ctx context.Context, c agentClient, repo string) (map[string]string, string, error) {
	raw, status, err := c.do(ctx, "GET", "/api/v1/repositories?limit=1000&q="+url.QueryEscape(repo), nil, 16<<20)
	if err != nil || status != 200 {
		return nil, "", fmt.Errorf("cannot read target repositories (HTTP %d)", status)
	}
	var repos struct {
		Items []struct {
			Name   string `json:"name"`
			Format string `json:"format"`
			Mode   string `json:"mode"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &repos) != nil {
		return nil, "", errors.New("unreadable target repository list")
	}
	format := ""
	for _, r := range repos.Items {
		if r.Name == repo && r.Mode == "hosted" {
			format = r.Format
		}
	}
	if format == "" {
		return nil, "", fmt.Errorf("target repository %s does not exist as a hosted repository; create it first", repo)
	}
	out := map[string]string{}
	cursor := ""
	for pages := 0; pages < nexusPageLimit; pages++ {
		target := "/api/v1/repositories/" + repo + "/artifacts?limit=1000&metadata=omit"
		if cursor != "" {
			target += "&cursor=" + url.QueryEscape(cursor)
		}
		raw, status, err := c.do(ctx, "GET", target, nil, 64<<20)
		if err != nil || status != 200 {
			return nil, "", fmt.Errorf("cannot read target artifacts of %s (HTTP %d)", repo, status)
		}
		var page struct {
			Items []struct {
				Path   string `json:"path"`
				Digest string `json:"digest"`
			} `json:"items"`
			Next string `json:"next"`
		}
		if json.Unmarshal(raw, &page) != nil {
			return nil, "", errors.New("unreadable target artifact page")
		}
		for _, item := range page.Items {
			out[item.Path] = item.Digest
		}
		if page.Next == "" {
			return out, format, nil
		}
		cursor = page.Next
	}
	return nil, "", errors.New("target listing exceeds its page limit")
}

func buildMigrationPlan(ctx context.Context, n nexusSource, target agentClient, pairs [][2]string) (migrationPlan, error) {
	started := time.Now()
	format := migrationPlanFormat
	if n.kind != "nexus" {
		format = "cratectl-" + n.kind + "-migration-plan-v1"
	}
	plan := migrationPlan{Format: format, GeneratedAt: started.UTC(), SourceURL: n.base, Unsupported: []string{}, Actions: []migrationAction{}, Mappings: []migrationMapping{}, Roles: []string{}}
	repos, server, err := sourceRepositories(ctx, n)
	if err != nil {
		return plan, err
	}
	plan.Repositories, plan.SourceServer = repos, server
	if raw, _, status, err := n.get(ctx, "/service/rest/v1/security/roles", 16<<20); n.kind == "nexus" && err == nil && status == 200 {
		var roles []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &roles) == nil {
			for _, r := range roles {
				plan.Roles = append(plan.Roles, r.ID)
			}
		}
	}
	if raw, _, status, err := n.get(ctx, "/service/rest/v1/security/users", 16<<20); n.kind == "nexus" && err == nil && status == 200 {
		var users []json.RawMessage
		if json.Unmarshal(raw, &users) == nil {
			plan.Users = len(users)
		}
	}
	mapped := map[string]bool{}
	for _, pair := range pairs {
		mapped[pair[0]] = true
		m := migrationMapping{Source: pair[0], Target: pair[1]}
		for _, r := range repos {
			if r.Name == pair[0] {
				m.SourceFormat, m.SourceType = r.Format, r.Type
			}
		}
		existing, format, err := targetInventory(ctx, target, pair[1])
		if err != nil {
			return plan, err
		}
		m.TargetFormat = format
		switch {
		case m.SourceFormat == "":
			m.Reason = "the source repository does not exist"
		case m.SourceType != "hosted":
			m.Reason = "only hosted source repositories are migrated; recreate " + m.SourceType + " repositories in cratectl"
		case !readsFormat(n.kind, m.SourceFormat):
			m.Reason = unreadReason(n.kind, m.SourceFormat)
		case nexusFormats[m.SourceFormat] != format:
			m.Reason = "target format " + format + " does not match source format " + m.SourceFormat
		default:
			m.Supported = true
		}
		if !m.Supported {
			plan.Unsupported = append(plan.Unsupported, pair[0]+": "+m.Reason)
			plan.Mappings = append(plan.Mappings, m)
			continue
		}
		assets, err := sourceAssets(ctx, n, pair[0])
		if err != nil {
			return plan, err
		}
		var blobBytes int64
		for _, a := range assets {
			m.Assets++
			m.Bytes += a.Size
			if m.SourceFormat == "docker" || m.SourceFormat == "container" {
				action := migrationAction{Source: pair[0], Target: pair[1], Path: a.Path, Size: a.Size, SHA256: a.SHA256, Format: m.SourceFormat}
				action.Action = dockerAction(ctx, target, &action, existing)
				switch action.Action {
				case "referenced":
					m.Referenced++
					blobBytes += a.Size
				case "unsupported":
					plan.Unsupported = append(plan.Unsupported, pair[0]+"/"+a.Path+": not a Docker manifest or blob this importer recognizes")
				case "skip":
					m.Skip++
				case "conflict":
					m.Conflicts++
				default:
					m.Copy++
					plan.CopyBytes += a.Size
				}
				plan.Actions = append(plan.Actions, action)
				continue
			}
			targetPath, derived := migrationTarget(m.SourceFormat, a.Path)
			action := migrationAction{Source: pair[0], Target: pair[1], Path: a.Path, Size: a.Size, SHA256: a.SHA256, Format: m.SourceFormat, TargetPath: targetPath, Download: a.Download}
			digest, present := existing[targetPath]
			switch {
			case derived:
				action.Action = "derived"
				m.Derived++
			case targetPath == "":
				action.Action = "unsupported"
				plan.Unsupported = append(plan.Unsupported, pair[0]+"/"+a.Path+": no location in cratectl's "+format+" layout")
			case len(a.SHA256) != 64 || a.Size < 0 || a.Size > maxAssetBytes:
				action.Action = "unsupported"
				plan.Unsupported = append(plan.Unsupported, pair[0]+"/"+a.Path+": no SHA-256 or too large")
			case present && digest == a.SHA256:
				action.Action = "skip"
				m.Skip++
			case present:
				action.Action = "conflict"
				m.Conflicts++
			default:
				action.Action = "copy"
				m.Copy++
				plan.CopyBytes += a.Size
			}
			plan.Actions = append(plan.Actions, action)
		}
		if m.Copy > 0 {
			// At most every blob is new; blobs already in cratectl are not
			// copied again.
			plan.CopyBytes += blobBytes
		}
		plan.Mappings = append(plan.Mappings, m)
	}
	for _, r := range repos {
		if !mapped[r.Name] {
			plan.Unsupported = append(plan.Unsupported, r.Name+": not mapped ("+r.Format+" "+r.Type+")")
		}
	}
	plan.Grants, plan.UntranslatedPrivileges, err = translateRoles(ctx, n, pairs, n.roles)
	if err != nil {
		return plan, err
	}
	if len(plan.Roles) > 0 || plan.Users > 0 {
		plan.Unsupported = append(plan.Unsupported, fmt.Sprintf("security: %d roles and %d users are inventoried, not migrated; translate them to cratectl grants explicitly, never broader", len(plan.Roles), plan.Users))
	}
	plan.Cutover = "Run sync until it copies nothing, run verify until it is complete, then run cutover --authorize-source-change to make the mapped source repositories read-only, run a final sync and verify, and point clients at cratectl."
	plan.Recovery = "Until clients move, the source keeps serving. rollback --authorize-source-change restores the source write policies recorded at cutover; cratectl copies remain and can be archived or removed."
	if n.kind == "pulp" {
		plan.Cutover = "Run sync until it copies nothing and verify until it is complete. Pulp cannot freeze repositories through its API, so freeze writes by hand (for example, remove upload permissions), then run cutover --authorize-source-change --source-frozen, which records the source inventory fingerprint. Run a final sync and verify, then point clients at cratectl."
		plan.Recovery = "Until clients move, the source keeps serving. rollback --authorize-source-change --source-frozen reports whether the source changed since cutover; cratectl copies remain and can be archived or removed."
	}
	if n.kind == "artifactory" {
		plan.Cutover = "Run sync until it copies nothing and verify until it is complete. Then run cutover --authorize-source-change, which blacks out the mapped source repositories where the source's edition allows it. Otherwise, freeze writes by hand and add --source-frozen. Cutover records the source inventory fingerprint. Run a final sync and verify, then point clients at cratectl."
		plan.Recovery = "Until clients move, the source keeps serving. rollback --authorize-source-change lifts the blackout (or, with --source-frozen, reports whether the source changed since cutover); cratectl copies remain and can be archived or removed."
	}
	plan.InventoryTook = time.Since(started).Round(time.Millisecond).String()
	return plan, nil
}

type migrationCheckpoint struct {
	Completed map[string]string `json:"completed"`
	Updated   time.Time         `json:"updated_at"`
}

func syncMigration(ctx context.Context, n nexusSource, target agentClient, pairs [][2]string, state string, maxAssets int, out io.Writer) error {
	started := time.Now()
	plan, err := buildMigrationPlan(ctx, n, target, pairs)
	if err != nil {
		return err
	}
	checkpoint := migrationCheckpoint{Completed: map[string]string{}}
	if raw, err := os.ReadFile(filepath.Join(state, "checkpoint.json")); err == nil {
		if json.Unmarshal(raw, &checkpoint) != nil || checkpoint.Completed == nil {
			return errors.New("the checkpoint is unreadable; preserve it and inspect it before resuming")
		}
	}
	copied, skipped, resumed, conflicts := 0, 0, 0, []string{}
	var copiedBytes int64
	for _, a := range plan.Actions {
		key := a.Source + "\x00" + a.Path
		switch a.Action {
		case "skip":
			if checkpoint.Completed[key] == a.SHA256 {
				resumed++
			} else {
				skipped++
			}
			continue
		case "conflict":
			if a.Tag != "" && a.Present != "" && checkpoint.Completed[key] == a.Present {
				// This migration set the tag, and the source has moved it
				// since: follow the source.
				break
			}
			conflicts = append(conflicts, a.Source+"/"+a.Path)
			continue
		case "unsupported", "derived", "referenced":
			continue
		}
		if checkpoint.Completed[key] == a.SHA256 {
			resumed++
			continue
		}
		if maxAssets > 0 && copied >= maxAssets {
			json.NewEncoder(out).Encode(map[string]any{"interrupted": true, "copied": copied, "checkpoint": filepath.Join(state, "checkpoint.json")})
			return errors.New("stopped at --max-assets; run sync again to resume from the checkpoint")
		}
		if err := copyAsset(ctx, n, target, a); err != nil {
			return fmt.Errorf("copy %s/%s: %w; the checkpoint records completed assets", a.Source, a.Path, err)
		}
		checkpoint.Completed[key] = a.SHA256
		checkpoint.Updated = time.Now().UTC()
		if err := writeState(state, "checkpoint.json", checkpoint); err != nil {
			return err
		}
		copied++
		copiedBytes += a.Size
	}
	granted, err := applyGrants(ctx, target, plan.Grants)
	if err != nil {
		return err
	}
	report := map[string]any{"copied": copied, "copied_bytes": copiedBytes, "already_present": skipped, "resumed_from_checkpoint": resumed, "conflicts": conflicts, "grants": granted,
		"unsupported": plan.Unsupported, "duration": time.Since(started).Round(time.Millisecond).String()}
	if err := writeState(state, "sync.json", report); err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	if len(conflicts) > 0 {
		return errors.New("conflicting assets were left unchanged; resolve them before cutover")
	}
	return nil
}

// copyAsset downloads one asset, verifies its size and SHA-256 against the
// source inventory, and publishes the verified bytes to cratectl with the
// expected digest, so cratectl verifies them again.
func copyAsset(ctx context.Context, n nexusSource, target agentClient, a migrationAction) error {
	if path.Clean(a.Path) != a.Path || strings.HasPrefix(a.Path, "/") || strings.HasPrefix(a.Path, "../") {
		return errors.New("unsafe asset path")
	}
	if a.Format == "docker" || a.Format == "container" {
		return copyDockerAsset(ctx, n, target, a)
	}
	escaped := (&url.URL{Path: a.Path}).EscapedPath()
	download := n.base + "/repository/" + url.PathEscape(a.Source) + "/" + escaped
	if n.kind == "artifactory" {
		download = n.base + "/artifactory/" + url.PathEscape(a.Source) + "/" + escaped
	}
	if n.kind == "pulp" {
		base, err := pulpDownloadBase(ctx, n, a.Source)
		if err != nil {
			return err
		}
		if a.Download != "" {
			if path.Clean(a.Download) != a.Download || strings.HasPrefix(a.Download, "/") || strings.HasPrefix(a.Download, "../") {
				return errors.New("unsafe asset download path")
			}
			escaped = (&url.URL{Path: a.Download}).EscapedPath()
		}
		download = base + escaped
	}
	req, err := http.NewRequestWithContext(ctx, "GET", download, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(n.user, n.password)
	response, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("source answered HTTP %d", response.StatusCode)
	}
	file, err := os.CreateTemp("", "cratectl-migrate-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	h := crypt.SHA256()
	size, err := io.Copy(io.MultiWriter(file, h), io.LimitReader(response.Body, maxAssetBytes+1))
	if err != nil {
		return err
	}
	if size != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("downloaded bytes do not match the source inventory's size and SHA-256")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if a.TargetPath == "" {
		a.TargetPath = a.Path
	}
	return publishMigrated(ctx, n, target, a, file)
}

func verifyMigration(ctx context.Context, n nexusSource, target agentClient, pairs [][2]string) (map[string]any, error) {
	started := time.Now()
	missing, different, verified := []string{}, []string{}, 0
	for _, pair := range pairs {
		assets, err := sourceAssets(ctx, n, pair[0])
		if err != nil {
			return nil, err
		}
		existing, _, err := targetInventory(ctx, target, pair[1])
		if err != nil {
			return nil, err
		}
		format := ""
		if repos, _, err := sourceRepositories(ctx, n); err == nil {
			for _, r := range repos {
				if r.Name == pair[0] {
					format = r.Format
				}
			}
		}
		for _, a := range assets {
			if format == "docker" || format == "container" {
				action := migrationAction{Source: pair[0], Target: pair[1], Path: a.Path, Size: a.Size, SHA256: a.SHA256, Format: format}
				switch dockerAction(ctx, target, &action, existing) {
				case "referenced":
				case "skip":
					verified++
				case "conflict":
					different = append(different, pair[0]+"/"+a.Path)
				default:
					missing = append(missing, pair[0]+"/"+a.Path)
				}
				continue
			}
			targetPath, derived := migrationTarget(format, a.Path)
			if derived {
				continue
			}
			digest, ok := existing[targetPath]
			switch {
			case !ok:
				missing = append(missing, pair[0]+"/"+a.Path)
			case digest != a.SHA256:
				different = append(different, pair[0]+"/"+a.Path)
			default:
				verified++
			}
		}
	}
	return map[string]any{"complete": len(missing) == 0 && len(different) == 0, "verified": verified, "missing": missing, "different": different,
		"duration": time.Since(started).Round(time.Millisecond).String()}, nil
}

// switchSource sets the mapped source repositories' write policy to DENY at
// cutover, recording the previous policies, and restores them at rollback.
func switchSource(ctx context.Context, n nexusSource, target agentClient, pairs [][2]string, state, command string, out io.Writer) error {
	recorded := map[string]string{}
	if command == "cutover" {
		report, err := verifyMigration(ctx, n, target, pairs)
		if err != nil {
			return err
		}
		if !report["complete"].(bool) {
			return errors.New("cutover needs a complete verification; run sync and verify first")
		}
	} else {
		raw, err := os.ReadFile(filepath.Join(state, "cutover.json"))
		if err != nil || json.Unmarshal(raw, &recorded) != nil {
			return errors.New("no cutover record to roll back")
		}
	}
	if n.kind == "artifactory" {
		return artifactorySwitch(ctx, n, pairs, state, command, recorded, out)
	}
	if n.kind == "pulp" {
		return frozenSwitch(ctx, n, pairs, state, command, recorded, out)
	}
	repos, _, err := sourceRepositories(ctx, n)
	if err != nil {
		return err
	}
	changed := map[string]string{}
	for _, pair := range pairs {
		format := ""
		for _, r := range repos {
			if r.Name == pair[0] && r.Type == "hosted" {
				format = map[string]string{"raw": "raw", "maven2": "maven", "npm": "npm", "pypi": "pypi", "docker": "docker"}[r.Format]
			}
		}
		if format == "" {
			return fmt.Errorf("source repository %s is not a supported hosted repository", pair[0])
		}
		endpoint := "/service/rest/v1/repositories/" + format + "/hosted/" + url.PathEscape(pair[0])
		raw, _, status, err := n.get(ctx, endpoint, 1<<20)
		if err != nil || status != 200 {
			return fmt.Errorf("cannot read the configuration of %s (HTTP %d)", pair[0], status)
		}
		var config map[string]any
		if json.Unmarshal(raw, &config) != nil {
			return errors.New("unreadable source repository configuration")
		}
		storage, _ := config["storage"].(map[string]any)
		current, _ := storage["writePolicy"].(string)
		next := "DENY"
		if command == "cutover" {
			recorded[pair[0]] = current
		} else {
			next = recorded[pair[0]]
			if next == "" {
				return fmt.Errorf("the cutover record has no policy for %s", pair[0])
			}
		}
		storage["writePolicy"] = next
		body, _ := json.Marshal(config)
		req, err := http.NewRequestWithContext(ctx, "PUT", n.base+endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.SetBasicAuth(n.user, n.password)
		req.Header.Set("Content-Type", "application/json")
		response, err := n.client.Do(req)
		if err != nil {
			return err
		}
		response.Body.Close()
		if response.StatusCode != 204 && response.StatusCode != 200 {
			return fmt.Errorf("the source refused the change to %s (HTTP %d)", pair[0], response.StatusCode)
		}
		changed[pair[0]] = current + " -> " + next
	}
	if command == "cutover" {
		if err := writeState(state, "cutover.json", recorded); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{command: changed, "at": time.Now().UTC().Format(time.RFC3339)})
}
