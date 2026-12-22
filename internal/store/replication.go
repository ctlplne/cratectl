// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Replication limits (ADR 0109).
const (
	ReplicationPageLimit     = 500
	ReplicationOriginHops    = 16
	replicationMinInterval   = 60
	replicationMaxInterval   = 86400
	replicationMinRate       = 64 << 10
	replicationMaxRate       = 16 << 30
	replicationMetadataLimit = 1 << 20
)

// ReplicationSettings make a hosted repository a read-only replica of one
// source repository's replication feed.
type ReplicationSettings struct {
	// Mode is pull (the replica reads Source) or push (a source writes
	// through the replica's ingest API and Source is unset).
	Mode string `json:"mode,omitempty"`
	// Source is the source repository's feed root:
	// https://HOST/api/v1/repositories/NAME/replication/
	Source          upstream.Config `json:"source"`
	IntervalSeconds int             `json:"interval_seconds"`
	BytesPerSecond  int64           `json:"bytes_per_second,omitempty"`
	// Deletion is mirror (withdraw what the source deletes) or retain (keep
	// copies of deleted entries). Entries withdrawn by source policy are
	// withdrawn under either.
	Deletion string `json:"deletion"`
}

// ReplicableFormat reports whether a format's repositories can be replicated:
// those whose native views derive from artifact rows alone, each enabled once
// a stock client proves it (ADR 0109).
func ReplicableFormat(format string) bool {
	return format == "generic" || format == "maven" || format == "npm" || format == "pypi" || format == "oci" || format == GitLFSFormat || format == LuaRocksFormat || format == HelmFormat ||
		format == RubyGemsFormat || format == AnsibleFormat || format == PubFormat ||
		format == TerraformFormat || format == ConanFormat || format == SwiftFormat ||
		format == HuggingFaceFormat || format == "cargo" || format == "conda" || format == "composer" || format == "go" || format == "nuget" || format == "cran" || format == BazelFormat || format == PuppetFormat || format == ChefFormat || format == CocoaPodsFormat || format == RPMFormat || format == "apt" || format == APKFormat || format == OPKGFormat || format == HexFormat || format == P2Format || format == BowerFormat || format == VCSFormat || format == VagrantFormat || format == NixFormat || format == JetBrainsFormat || format == VSIXFormat || format == AgentPluginsFormat || format == MLFormat || format == NGCFormat || format == SkillsFormat
}

// ValidReplicationEntry checks a present feed entry against the replica's
// format rules before any bytes are fetched, so a source cannot place a
// reference its format would never publish.
func ValidReplicationEntry(r Repository, e ReplicationEntry) bool {
	if r.Format == "generic" || r.Format == "maven" {
		return true
	}
	return materializedLifecycleReference(r, Artifact{Path: e.Path, Digest: e.Digest, Size: e.Size, MediaType: e.MediaType, Metadata: e.Metadata})
}

func (r ReplicationSettings) validate(format string) error {
	if !ReplicableFormat(format) {
		return errors.New("replication supports generic, Maven, Git LFS, LuaRocks, Helm, RubyGems, Ansible, Chef, CocoaPods, Pub, Puppet, Terraform, Conan, Swift, Hugging Face, Bazel, Cargo, Conda, Composer, CRAN, Go, NuGet, npm, PyPI, OCI, RPM, APT, Alpine, opkg, Vagrant, Nix, Hex, p2, Bower, VCS, JetBrains, VS Code extensions, Agent Plugins, machine learning, NVIDIA NIM and Skills repositories")
	}
	if r.IntervalSeconds < replicationMinInterval || r.IntervalSeconds > replicationMaxInterval {
		return errors.New("replication interval must be 60 to 86400 seconds")
	}
	if r.BytesPerSecond != 0 && (r.BytesPerSecond < replicationMinRate || r.BytesPerSecond > replicationMaxRate) {
		return errors.New("replication rate must be unlimited or 64 KiB/s to 16 GiB/s")
	}
	if r.Deletion != "mirror" && r.Deletion != "retain" {
		return errors.New("replication deletion must be mirror or retain")
	}
	if r.Mode == "push" {
		if r.Source.URL != "" || len(r.Source.Networks) != 0 || r.Source.CredentialRef != "" || r.Source.Authentication != "" || r.Source.AllowSignedQuery {
			return errors.New("a push replica takes no source; its source pushes to it")
		}
		return nil
	}
	if r.Mode != "" && r.Mode != "pull" {
		return errors.New("replication mode must be pull or push")
	}
	if r.Source.AllowSignedQuery || r.Source.Authentication == "cargo-token" {
		return errors.New("replication sources use bearer or basic credentials without signed queries")
	}
	if ref := r.Source.CredentialRef; ref != "" && !Name.MatchString(ref) {
		return errors.New("invalid credential reference")
	}
	if !strings.HasSuffix(r.Source.URL, "/replication/") {
		return errors.New("replication source must be a repository's /replication/ feed URL")
	}
	endpoint, err := upstream.New(r.Source, "")
	if err != nil {
		return err
	}
	endpoint.Close()
	return nil
}

// ReplicationPush configures a hosted repository to push its feed to a push
// replica's ingest API (ADR 0109).
type ReplicationPush struct {
	// Target is the replica's replication root:
	// https://HOST/api/v1/repositories/NAME/replication/
	Target          upstream.Config `json:"target"`
	IntervalSeconds int             `json:"interval_seconds"`
	BytesPerSecond  int64           `json:"bytes_per_second,omitempty"`
}

func (r ReplicationPush) validate(format string) error {
	if !ReplicableFormat(format) {
		return errors.New("push replication supports the replicable formats only")
	}
	if r.IntervalSeconds < replicationMinInterval || r.IntervalSeconds > replicationMaxInterval {
		return errors.New("replication interval must be 60 to 86400 seconds")
	}
	if r.BytesPerSecond != 0 && (r.BytesPerSecond < replicationMinRate || r.BytesPerSecond > replicationMaxRate) {
		return errors.New("replication rate must be unlimited or 64 KiB/s to 16 GiB/s")
	}
	if r.Target.AllowSignedQuery || r.Target.Authentication == "cargo-token" || !strings.HasSuffix(r.Target.URL, "/replication/") {
		return errors.New("a push target is a repository's /replication/ URL with a bearer or basic credential")
	}
	if ref := r.Target.CredentialRef; ref != "" && !Name.MatchString(ref) {
		return errors.New("invalid credential reference")
	}
	endpoint, err := upstream.New(r.Target, "")
	if err != nil {
		return err
	}
	endpoint.Close()
	return nil
}

// ReplicationHop names one feed an entry was replicated through.
type ReplicationHop struct {
	Feed string `json:"feed"`
	// Source is the opaque identity of the repository behind the feed.
	Source string `json:"source"`
}

// ReplicationEntry is one path of a source repository as a replica sees it.
// A withdrawn entry carries no content: the source deleted it, or current
// policy (denial or pending review) forbids consuming it.
type ReplicationEntry struct {
	Path      string          `json:"path"`
	State     string          `json:"state"`
	Reason    string          `json:"reason,omitempty"`
	Digest    string          `json:"digest,omitempty"`
	Size      int64           `json:"size,omitempty"`
	MediaType string          `json:"media_type,omitempty"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	// Created is when the source first published the entry. A replica keeps
	// it, so formats that order by publication time agree with the source.
	Created *time.Time `json:"created,omitempty"`
	// Yank is a Python distribution's yank state, which the replica keeps.
	Yank   *ReplicationYank `json:"yank,omitempty"`
	Origin []ReplicationHop `json:"origin"`
}

// ReplicationYank is a yanked Python distribution's reason.
type ReplicationYank struct {
	Reason string `json:"reason"`
}

// ReplicableSource reports whether a repository can be a replication source:
// a hosted repository of a replicable format, a Helm, Pub, Ansible, Swift,
// Conan, RubyGems or Git LFS proxy, whose cached files a hosted replica
// receives (ADR 0197), or a Pub, Ansible, Swift, Conan or RubyGems group, whose
// owned files it receives (ADR 0202).
func ReplicableSource(r Repository) bool {
	return r.Mode == "hosted" && ReplicableFormat(r.Format) || r.Mode == "proxy" && (proxyHostedPath[r.Format] != "" || proxyAtHostedPaths[r.Format] != "") ||
		r.Mode == "group" && len(groupArchives[r.Format].media) != 0
}

// proxyHostedPath maps the file name f that ends a catalog-bound proxy's
// pinned locator, sha256/DIGEST/f, to the path a hosted repository of its
// format serves it at, as a SQL expression: Helm charts and provenance files,
// Ansible collections and RubyGems archives keep their file names under their
// directories, and a Pub archive NAME-VERSION.tar.gz moves to
// packages/NAME/versions/.
var proxyHostedPath = map[string]string{
	HelmFormat:     `'` + helmchart.ChartDirectory + `'||f`,
	AnsibleFormat:  `'` + galaxy.Directory + `'||f`,
	PubFormat:      `'` + pubpkg.ArchiveDirectory + `'||split_part(f,'-',1)||'/versions/'||substr(f,length(split_part(f,'-',1))+2)`,
	RubyGemsFormat: `'` + rubygem.GemDirectory + `'||f`,
}

// proxyPinnedLocator is the pattern of a catalog-bound proxy's pinned
// locators and the SQL expression of the file name f that ends one: a
// RubyGems proxy keeps each archive at sha256/DIGEST/NAME/FULL_NAME.gem (ADR
// 0097), the others at sha256/DIGEST/f.
func proxyPinnedLocator(format string) (file, pattern string) {
	if format == RubyGemsFormat {
		return `split_part(a.path,'/',4)`, `^sha256/[0-9a-f]{64}/[^/]+/[^/]+$`
	}
	return `split_part(a.path,'/',3)`, `^sha256/[0-9a-f]{64}/[^/]+$`
}

// rubyGemsHostedFile matches the file name of a hosted gem path.
var rubyGemsHostedFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*\.gem$`)

// proxyAtHostedPaths is where a proxy that keeps cached files at their
// hosted paths already stores them, beside catalogs no hosted repository
// holds: Swift release archives, Conan recipe and package files, which path
// order lists before the manifest that names them, and Git LFS objects
// (ADR 0197).
var proxyAtHostedPaths = map[string]string{SwiftFormat: swiftpkg.ArchiveDirectory, ConanFormat: conanpkg.Directory, GitLFSFormat: GitLFSObjectDirectory}

// proxyFeed lists a proxy's cached files at their hosted paths, the newest
// stored copy of each.
func proxyFeed(format string) string {
	if directory := proxyAtHostedPaths[format]; directory != "" {
		return `SELECT left(a.path,2049),left(a.digest,65),a.size,left(a.media_type,257),
 CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END,a.created_at,COALESCE(d.decision,a.decision),
 COALESCE(nl.deleted,false),'[]'::jsonb,false,''
FROM cratectl.artifacts a ` + decisionJoin + nativeLifecycleJoin + `
WHERE a.repository=$1 AND a.path LIKE '` + directory + `%' AND a.path COLLATE "C" > $2 COLLATE "C" ORDER BY a.path COLLATE "C" LIMIT $3`
	}
	file, pattern := proxyPinnedLocator(format)
	return `SELECT p.hosted,p.digest,p.size,p.media_type,p.metadata,p.created_at,p.decision,p.deleted,'[]'::jsonb,false,''
FROM (SELECT DISTINCT ON (hosted) ` + proxyHostedPath[format] + ` AS hosted,left(a.digest,65) AS digest,a.size,left(a.media_type,257) AS media_type,
 CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END AS metadata,a.created_at,COALESCE(d.decision,a.decision) AS decision,COALESCE(nl.deleted,false) AS deleted
 FROM cratectl.artifacts a ` + decisionJoin + nativeLifecycleJoin + `
 CROSS JOIN LATERAL (SELECT ` + file + ` AS f) file
 WHERE a.repository=$1 AND a.path ~ '` + pattern + `'
 ORDER BY hosted, a.created_at DESC) p
WHERE p.hosted COLLATE "C" > $2 COLLATE "C" ORDER BY p.hosted COLLATE "C" LIMIT $3`
}

// proxyPinnedFile reverses proxyHostedPath: the file name a hosted path's
// pinned locators end in.
func proxyPinnedFile(format, hosted string) (string, bool) {
	switch format {
	case HelmFormat:
		_, archive := helmchart.ParsePath(hosted)
		_, provenance := helmchart.ParseProvenancePath(hosted)
		return strings.TrimPrefix(hosted, helmchart.ChartDirectory), archive || provenance
	case AnsibleFormat:
		namespace, name, version, ok := galaxy.ParseArtifactPath(hosted)
		return galaxy.FileName(namespace, name, version), ok
	case PubFormat:
		name, version, ok := pubpkg.ParseArchivePath(hosted)
		return name + "-" + version + ".tar.gz", ok
	case RubyGemsFormat:
		file, ok := strings.CutPrefix(hosted, rubygem.GemDirectory)
		return file, ok && rubyGemsHostedFile.MatchString(file)
	}
	return "", false
}

// proxyStoredQuery finds the newest stored copy of a proxy's file at a
// hosted path: by its pinned locator, or for Swift at the path itself.
func proxyStoredQuery(format, hosted string) (string, string, bool) {
	switch format {
	case SwiftFormat:
		_, _, ok := swiftpkg.ParseArchivePath(hosted)
		return `SELECT path,digest,size,media_type,created_at FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, hosted, ok
	case ConanFormat:
		_, ok := conanpkg.ParsePath(hosted)
		return `SELECT path,digest,size,media_type,created_at FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, hosted, ok
	case GitLFSFormat:
		oid := path.Base(hosted)
		ok := ValidGitLFSOID(oid) && GitLFSObjectPath(oid) == hosted
		return `SELECT path,digest,size,media_type,created_at FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, hosted, ok
	}
	file, ok := proxyPinnedFile(format, hosted)
	prefix := `^sha256/[0-9a-f]{64}/`
	if format == RubyGemsFormat {
		prefix += `[^/]+/`
	}
	return `SELECT path,digest,size,media_type,created_at FROM cratectl.artifacts WHERE repository=$1 AND path ~ $2 ORDER BY created_at DESC LIMIT 1`,
		prefix + regexp.QuoteMeta(file) + `$`, ok
}

// ProxyStoredFile is the newest stored copy of a catalog-bound proxy's file
// at its hosted path, for a replica's fetch.
func (s *Store) ProxyStoredFile(ctx context.Context, i Identity, repo, hosted string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Mode != "proxy" || !ReplicableSource(r) {
			return ErrConflict
		}
		query, match, ok := proxyStoredQuery(r.Format, hosted)
		if !ok {
			return ErrNotFound
		}
		return tx.QueryRow(ctx, query, repo, match).Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Created)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return a, err
}

// ReplicationEntries reads one page of a replication source's feed, ordered
// by path after the given path.
func (s *Store) ReplicationEntries(ctx context.Context, i Identity, repo, after string, limit int) ([]ReplicationEntry, bool, error) {
	if limit < 1 || limit > ReplicationPageLimit || len(after) > 2048 || strings.ContainsRune(after, 0) {
		return nil, false, ErrConflict
	}
	out := []ReplicationEntry{}
	more := false
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if !ReplicableSource(r) {
			return ErrConflict
		}
		if r.Mode == "group" {
			out, more, err = groupFeed(ctx, tx, i, r, after, limit)
			return err
		}
		query := `SELECT left(a.path,2049),left(a.digest,65),a.size,left(a.media_type,257),
 CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END,a.created_at,COALESCE(d.decision,a.decision),
 COALESCE(nl.deleted,false),COALESCE(e.origin,'[]'::jsonb),COALESCE(y.yanked,false),left(COALESCE(y.reason,''),4096)
FROM cratectl.artifacts a ` + decisionJoin + nativeLifecycleJoin + `
LEFT JOIN cratectl.replication_entries e ON (e.tenant,e.repository,e.path)=(a.tenant,a.repository,a.path)
LEFT JOIN cratectl.python_yanks y ON (y.tenant,y.repository,y.filename)=(a.tenant,a.repository,a.path)
WHERE a.repository=$1 AND a.path COLLATE "C" > $2 COLLATE "C" ORDER BY a.path COLLATE "C" LIMIT $3`
		if r.Mode == "proxy" {
			query = proxyFeed(r.Format)
		}
		rows, err := tx.Query(ctx, query, repo, after, limit+1, replicationMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e ReplicationEntry
			var decision string
			var deleted bool
			var origin []byte
			var created time.Time
			var yanked bool
			var reason string
			if err := rows.Scan(&e.Path, &e.Digest, &e.Size, &e.MediaType, &e.Metadata, &created, &decision, &deleted, &origin, &yanked, &reason); err != nil {
				return err
			}
			if len(out) == limit {
				more = true
				break
			}
			if json.Unmarshal(origin, &e.Origin) != nil || len(e.Origin) > ReplicationOriginHops {
				return ErrConflict
			}
			var yank *ReplicationYank
			if yanked {
				yank = &ReplicationYank{Reason: reason}
			}
			if err := settleReplicationEntry(&e, created, decision, deleted, r.RequireReview, yank); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, more, err
}

// settleReplicationEntry completes a feed entry: withdrawn, without its
// content identity, when its row is deleted or policy refuses it; otherwise
// present, with its publication time and yank state.
func settleReplicationEntry(e *ReplicationEntry, created time.Time, decision string, deleted, review bool, yank *ReplicationYank) error {
	e.State = "present"
	switch {
	case deleted:
		e.State, e.Reason = "withdrawn", "deleted"
	case decision == "denied" || review && decision != "allowed":
		e.State, e.Reason = "withdrawn", "policy"
	}
	if e.State == "withdrawn" {
		e.Digest, e.Size, e.MediaType, e.Metadata = "", 0, "", nil
		return nil
	}
	e.Created, e.Yank = &created, yank
	if e.Metadata == nil {
		return ErrMetadataLimit
	}
	return nil
}
