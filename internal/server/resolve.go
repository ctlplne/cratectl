// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

var errUpstream = errors.New("configured upstream retrieval failed")
var errUpstreamIntegrity = errors.New("configured upstream checksum verification failed")

type resolvedArtifact struct {
	artifact             store.Artifact
	source               store.Repository
	groups               []string
	groupRevisions       map[string]int64
	cache                string
	ociImage             string
	ociRef               string
	admissions           []store.NativeAdmission
	goLatest             bool
	goMetadataAdmissions []store.NativeAdmission
	cargo                *cargoRead
	composerProxy        *composerProxyRead
	cranProxy            *store.CRANProxyAdmission
	helmProxy            *store.HelmProxyAdmission
	editorProxy          *store.EditorAdmission
	pubProxy             *store.PubProxyAdmission
	ansibleProxy         *store.AnsibleProxyAdmission
	rubyGemsProxy        *store.RubyGemsProxyAdmission
	condaProxy           *store.CondaProxyAdmission
	condaProxyChannel    *store.CondaProxyChannel
	condaGroupView       store.CondaSnapshot
	// selectedAtSnapshot marks a hosted read selected at the request's own
	// source snapshot by resolveServed (ADR 0199).
	selectedAtSnapshot bool
	// gitLFSUnavailable names the Git LFS group's proxy members whose
	// remotes failed during this transfer (ADR 0228).
	gitLFSUnavailable []string
	// ml repeats a machine learning file's selection at admission.
	ml *mlSelection
	// ngc repeats an NVIDIA NIM file's selection at admission.
	ngc *ngcSelection
}

// guardedBySelection reports whether the read's own selection is the check
// the response guard would repeat: a hosted read other than Go, through no
// group and no OCI tag, selected at the request's source snapshot (ADR 0199).
func (a resolvedArtifact) guardedBySelection() bool {
	return a.selectedAtSnapshot && a.source.Mode == "hosted" && a.source.Format != "go" && len(a.groups) == 0 && a.ociRef == "" &&
		a.cargo == nil && a.composerProxy == nil && a.cranProxy == nil && a.helmProxy == nil && a.pubProxy == nil && a.ansibleProxy == nil &&
		a.rubyGemsProxy == nil && a.condaProxy == nil && a.condaGroupView.Digest == ""
}

// resolveServed resolves a path for a response. A hosted read other than Go
// is selected at the request's own source snapshot: the check the response
// guard repeats after the bytes are verified (ADR 0199).
func (s *Server) resolveServed(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (resolvedArtifact, error) {
	if repo.Mode != "hosted" || repo.Format == "go" {
		return s.resolve(ctx, i, repo, p, force)
	}
	a, e := s.DB.ArtifactSelection(ctx, i, repo.Name, p, store.SourceSnapshot{Repository: repo.Name, Revision: repo.SourceRevision})
	return resolvedArtifact{artifact: a, source: repo, selectedAtSnapshot: true}, e
}

func (s *Server) resolve(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (resolvedArtifact, error) {
	if repo.Mode != "hosted" && !upstream.SafePath(p) {
		return resolvedArtifact{}, upstream.ErrPath
	}
	if repo.Format == "go" && repo.Mode == "proxy" && !goModuleAdvertisementPath(p) {
		return s.resolveGoModuleProxy(ctx, i, repo, p, force)
	}
	switch repo.Mode {
	case "hosted":
		a, e := s.DB.Artifact(ctx, i, repo.Name, p)
		return resolvedArtifact{artifact: a, source: repo}, e
	case "proxy":
		return s.resolveProxy(ctx, i, repo, p, force)
	case "group":
		if repo.Format == store.GitLFSFormat {
			return s.resolveGitLFSGroup(ctx, i, repo, p)
		}
		members := repo.Settings.Members
		longest := ""
		owner := ""
		for prefix, m := range repo.Settings.NamespaceOwners {
			if strings.HasPrefix(p, prefix) && len(prefix) > len(longest) {
				longest = prefix
				owner = m
			}
		}
		if owner != "" {
			members = []string{owner}
		}
		if repo.Settings.ProtectHostedNames {
			var e error
			if members, e = s.DB.GroupPathMembers(ctx, i, repo.Name, p); e != nil {
				return resolvedArtifact{}, e
			}
		}
		var goAdmissions []store.NativeAdmission
		for _, member := range members {
			source, e := s.DB.Repository(ctx, i, member)
			if e != nil {
				return resolvedArtifact{}, e
			}
			if source.Mode == "group" || source.Format != repo.Format {
				return resolvedArtifact{}, store.ErrConflict
			}
			a, e := s.resolve(ctx, i, source, p, force)
			if repo.Format == "go" {
				goAdmissions = append(goAdmissions, a.admissions...)
				if len(goAdmissions) > 64 {
					return resolvedArtifact{}, store.ErrMetadataLimit
				}
			}
			if errors.Is(e, store.ErrNotFound) {
				continue
			}
			if e != nil {
				return a, e
			}
			if repo.RequireReview && a.artifact.Decision != "allowed" {
				return a, store.ErrReviewRequired
			}
			a.groups = append(a.groups, repo.Name)
			if repo.Format == "go" {
				// Earlier no-cache negatives authorize this request's fallback
				// only while their exact generations remain current at serving.
				a.admissions = goAdmissions
			}
			if a.groupRevisions == nil {
				a.groupRevisions = map[string]int64{}
			}
			a.groupRevisions[repo.Name] = repo.SourceRevision
			return a, nil
		}
		return resolvedArtifact{}, store.ErrNotFound
	default:
		return resolvedArtifact{}, store.ErrConflict
	}
}

// pollBudget bounds a retry loop by attempts and by time since its first
// attempt; whichever runs out first ends it.
type pollBudget struct {
	polls   int
	elapsed time.Duration
	used    int
	since   time.Time
}

// next records an attempt at now and reports whether it may proceed.
func (b *pollBudget) next(now time.Time) bool {
	if b.since.IsZero() {
		b.since = now
	}
	if b.used >= b.polls || now.Sub(b.since) >= b.elapsed {
		return false
	}
	b.used++
	return true
}

// resolveProxy answers a path from the cache or its upstream, and counts how.
func (s *Server) resolveProxy(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (resolvedArtifact, error) {
	result, asked, err := s.resolveProxyPath(ctx, i, repo, p, force)
	s.activity.cacheAnswer(result.cache, asked, err)
	return result, err
}

// resolveProxyPath also reports whether this call asked the upstream itself.
func (s *Server) resolveProxyPath(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (result resolvedArtifact, asked bool, err error) {
	result = resolvedArtifact{source: repo}
	nugetCatalog := repo.Format == "nuget" && strings.HasPrefix(p, "nuget-catalog/")
	needsFreshCatalog := !nugetCatalog && store.NeedsCurrentAnswer(repo.Format, p)
	// A proxy whose downloads bind to an admitted catalog (ADR 0081) admits
	// the catalog and file generations a request observed, so one that is
	// never fresh, as after an origin's no-cache, or that turns stale during
	// the request still serves what the request was admitted from.
	catalogBound := store.EditorProxyFormat(repo.Format) || repo.Format == store.HelmFormat || repo.Format == store.PubFormat || repo.Format == store.RubyGemsFormat || repo.Format == store.AnsibleFormat
	admitGeneration := repo.Format == "oci" || repo.Format == "go" || repo.Format == "cargo" || repo.Format == "nuget" || repo.Format == store.GitLFSFormat || needsFreshCatalog || catalogBound
	allowStale := func(entry store.Retrieval) bool {
		return !store.NeedsCurrentAnswer(repo.Format, p) && entry.StalePermitted() && (repo.Format != "cargo" || entry.SourceStale > 0)
	}
	waits := 0
	// A live retrieval lease is renewed by its holder while the fill makes
	// progress, so contenders wait on it for up to one lease period instead of
	// a fixed poll count that load alone could exhaust. Local fill-slot
	// saturation keeps the short fixed budget.
	var leaseWaitUntil time.Time
	leaseWaits := 0
	// Tenant fetch saturation shares the 40 fixed polls with fill-slot waits
	// and also ends two seconds after it first appears, so slow transactions
	// under load cannot stretch the refusal.
	patience := 40
	saturation := pollBudget{polls: patience, elapsed: 2 * time.Second}
	if repo.Format == "go" { // Its client does not come back.
		patience = int(slotPatience / (50 * time.Millisecond))
		saturation = pollBudget{polls: patience, elapsed: slotPatience}
	}
	waitLease := func() error {
		now := time.Now()
		if leaseWaitUntil.IsZero() {
			budget := s.ProxyLease
			if budget < 2*time.Second {
				budget = 2 * time.Second
			}
			leaseWaitUntil = now.Add(budget)
		}
		if !now.Before(leaseWaitUntil) {
			return store.ErrBusy
		}
		delay := 50 * time.Millisecond << min(leaseWaits, 3)
		leaseWaits++
		if remaining := leaseWaitUntil.Sub(now); delay > remaining {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	// A sibling can take a refresh lease after this request observed a cache
	// entry and before its readback runs. The reader then joins that fill as a
	// lease contender instead of failing busy; tenant saturation still refuses.
	joinSiblingRefresh := func(e error) (bool, error) {
		if !errors.Is(e, store.ErrBusy) || errors.Is(e, store.ErrFetchLimit) {
			return false, e
		}
		result.admissions, result.artifact, result.cache = nil, store.Artifact{}, ""
		force = false
		return true, waitLease()
	}
	sourceRetries := 0
	proofRetries := 0
	var proofRefresh *store.Retrieval
	// arrived is when this request first looked, by the database's clock. What
	// the source answered to another request after that is as current as an
	// answer of its own would be. A burst of requests thus asks once, also when
	// the source forbids resting on earlier answers.
	var arrived time.Time
	looked := false
	for {
		lease, e := s.DB.Retrieval(ctx, i, repo.Name, p, repo.SourceRevision)
		if e != nil && !errors.Is(e, store.ErrNotFound) {
			return result, asked, e
		}
		if !looked {
			looked, arrived = true, lease.Now
		}
		joined := e == nil && lease.State == "ready" && !lease.SourceChanged && lease.ChangedAt.After(arrived)
		if e == nil && lease.State != "fetching" && (lease.Fresh() || joined || lease.GitLFSVerifiedObject(repo)) && !force {
			switch lease.State {
			case "ready":
				if repo.Format == "nuget" || repo.Format == store.GitLFSFormat || needsFreshCatalog || catalogBound || joined && admitGeneration {
					result.admissions = []store.NativeAdmission{{Repository: repo.Name, Path: p, Generation: lease.Generation}}
				}
				result.cache = "hit"
				e = s.readProxyArtifact(ctx, i, repo, p, &result)
				if retry, err := joinSiblingRefresh(e); retry {
					if err != nil {
						return result, asked, err
					}
					continue
				}
				if errors.Is(e, store.ErrSourceChanged) && sourceRetries < 1 {
					sourceRetries++
					force = true
					continue
				}
				if errors.Is(e, store.ErrGoChecksumProofExpired) && repo.Format == "go" && proofRetries < 1 {
					proofRetries++
					force = true
					result.admissions = nil
					observed := lease
					proofRefresh = &observed
					continue
				}
				return result, asked, e
			case "negative":
				if repo.Format == store.GitLFSFormat && lease.LastStatus == http.StatusGone {
					return result, asked, store.ErrDeleted
				}
				if nugetCatalog {
					result.admissions = []store.NativeAdmission{{Repository: repo.Name, Path: p, Generation: lease.Generation}}
				}
				return result, asked, s.proxyAbsence(ctx, i, repo, p)
			case "failed":
				if lease.LastError == "upstream_checksum_fork" || lease.LastError == "upstream_checksum_authority_blocked" || lease.LastError == "upstream_checksum_legacy_review" {
					return result, asked, s.goChecksumFailedState(ctx, i, repo)
				}
				if lease.LastError == goModuleBudgetFailure && !allowStale(lease) {
					return result, asked, errGoModuleBudget
				}
				if lease.LastError == "repository_quota_exceeded" && !allowStale(lease) {
					return result, asked, store.ErrQuotaExceeded
				}
				if lease.LastError == store.StorageFullFailure && !allowStale(lease) {
					return result, asked, blob.ErrStorageFull
				}
				if allowStale(lease) {
					if admitGeneration {
						result.admissions = []store.OCIAdmission{{Repository: repo.Name, Path: p, Generation: lease.Generation, Stale: true}}
					}
					result.cache = "stale"
					e = s.readProxyArtifact(ctx, i, repo, p, &result)
					if retry, err := joinSiblingRefresh(e); retry {
						if err != nil {
							return result, asked, err
						}
						continue
					}
					return result, asked, e
				}
				return result, asked, errUpstream
			}
		}
		if e == nil && lease.State == "fetching" && lease.LeaseUntil.After(lease.Now) {
			force = false
			if e = waitLease(); e != nil {
				return result, asked, e
			}
			continue
		}
		if !s.fillSlots.acquire(i.Tenant, time.Now()) {
			// Contenders may observe the miss before its owner commits the lease.
			// Recheck boundedly so they can join that fill instead of consuming
			// another slot or failing merely because its SQL transaction waited.
			if waits >= patience {
				return result, asked, store.ErrBusy
			}
			waits++
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return result, asked, ctx.Err()
			case <-timer.C:
				continue
			}
		}
		token, e := crypt.Token()
		if e != nil {
			s.fillSlots.release(i.Tenant)
			return result, asked, e
		}
		if proofRefresh != nil {
			lease, e = s.DB.AcquireRetrievalRefresh(ctx, i, *proofRefresh, token, s.TenantProxyLimit, s.ProxyLease)
			proofRefresh = nil
		} else {
			lease, e = s.DB.AcquireRetrievalWithLease(ctx, i, repo.Name, p, token, force, s.TenantProxyLimit, s.ProxyLease, repo.SourceRevision)
		}
		if errors.Is(e, store.ErrFetchLimit) {
			// Tenant-wide saturation: no holder is filling this path for us.
			s.fillSlots.release(i.Tenant)
			force = false
			if waits >= patience || !saturation.next(time.Now()) {
				return result, asked, store.ErrBusy
			}
			waits++
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return result, asked, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if errors.Is(e, store.ErrBusy) {
			// Another holder owns a live lease; join it on the next read.
			s.fillSlots.release(i.Tenant)
			force = false
			if e = waitLease(); e != nil {
				return result, asked, e
			}
			continue
		}
		if e != nil {
			s.fillSlots.release(i.Tenant)
			return result, asked, e
		}
		if !lease.Acquired {
			s.fillSlots.release(i.Tenant)
			force = false
			continue
		}
		asked = true
		if e = s.fillOutlivingReader(ctx, i, repo, lease); e != nil {
			return result, asked, e
		}
		refreshed, e := s.DB.Retrieval(ctx, i, repo.Name, p, repo.SourceRevision)
		if e != nil {
			return result, asked, e
		}
		force = false
		switch refreshed.State {
		case "fetching":
			// A sibling may have started another editor refresh between
			// completing this lease and observing its result.
			if !store.EditorProxyFormat(repo.Format) && repo.Format != "go" {
				return result, asked, store.ErrBusy
			}
			if e = waitLease(); e != nil {
				return result, asked, e
			}
			continue
		case "ready":
			if admitGeneration {
				result.admissions = []store.OCIAdmission{{Repository: repo.Name, Path: p, Generation: refreshed.Generation}}
			}
			result.cache = "filled"
			if refreshed.LastStatus == 304 {
				result.cache = "revalidated"
			}
			e = s.readProxyArtifact(ctx, i, repo, p, &result)
			if retry, err := joinSiblingRefresh(e); retry {
				if err != nil {
					return result, asked, err
				}
				continue
			}
			if errors.Is(e, store.ErrSourceChanged) && sourceRetries < 1 {
				sourceRetries++
				force = true
				continue
			}
			return result, asked, e
		case "negative":
			if repo.Format == store.GitLFSFormat && refreshed.LastStatus == http.StatusGone {
				return result, asked, store.ErrDeleted
			}
			if repo.Format == "go" || repo.Format == "cargo" || repo.Format == store.GitLFSFormat || nugetCatalog {
				result.admissions = []store.NativeAdmission{{Repository: repo.Name, Path: p, Generation: refreshed.Generation}}
			}
			return result, asked, s.proxyAbsence(ctx, i, repo, p, result.admissions...)
		case "failed":
			if refreshed.LastError == "upstream_checksum_fork" || refreshed.LastError == "upstream_checksum_authority_blocked" || refreshed.LastError == "upstream_checksum_legacy_review" {
				return result, asked, s.goChecksumFailedState(ctx, i, repo)
			}
			if allowStale(refreshed) {
				if admitGeneration {
					result.admissions = []store.OCIAdmission{{Repository: repo.Name, Path: p, Generation: refreshed.Generation, Stale: true}}
				}
				result.cache = "stale"
				e = s.readProxyArtifact(ctx, i, repo, p, &result)
				if retry, err := joinSiblingRefresh(e); retry {
					if err != nil {
						return result, asked, err
					}
					continue
				}
				return result, asked, e
			}
			if refreshed.LastError == goModuleBudgetFailure {
				return result, asked, errGoModuleBudget
			}
			if refreshed.LastError == store.StorageFullFailure {
				return result, asked, blob.ErrStorageFull
			}
			if refreshed.LastError == "upstream_integrity_failure" {
				return result, asked, errUpstreamIntegrity
			}
			return result, asked, errUpstream
		default:
			return result, asked, store.ErrBusy
		}
	}
}

// readProxyArtifact retains opaque proof readback with the resolved request so
// the final common selection guard can recheck it after package disk readback.
func (s *Server) readProxyArtifact(ctx context.Context, i store.Identity, repo store.Repository, p string, result *resolvedArtifact) error {
	if repo.Format == "go" && !goModuleAdvertisementPath(p) && repo.Settings.GoChecksumAuthority != nil {
		request, err := gomodule.ParseRequest(p)
		if err != nil || request.Version == "" {
			return store.ErrGoModuleUnvalidated
		}
		admission, err := s.readGoModuleChecksumProof(ctx, i, repo, request.Coordinate, result.admissions...)
		if err != nil {
			return err
		}
		result.admissions = []store.NativeAdmission{admission}
	}
	artifact, err := s.proxyArtifact(ctx, i, repo, p, result.admissions...)
	if err != nil {
		return err
	}
	result.artifact = artifact
	return nil
}

func (s *Server) proxyArtifact(ctx context.Context, i store.Identity, repo store.Repository, p string, admissions ...store.NativeAdmission) (store.Artifact, error) {
	if repo.Format == "go" {
		if strings.HasPrefix(p, "go-latest/") {
			request, e := gomodule.ParseRequest(strings.TrimPrefix(p, "go-latest/") + "/@latest")
			if e != nil {
				return store.Artifact{}, store.ErrGoModuleUnvalidated
			}
			return s.DB.GoModuleLatestArtifact(ctx, i, repo.Name, request.Module, repo.SourceRevision, s.NativeMetadataBytes, admissions...)
		}
		if strings.HasPrefix(p, "go-catalog/") {
			request, e := gomodule.ParseRequest(strings.TrimPrefix(p, "go-catalog/") + "/@v/list")
			if e != nil {
				return store.Artifact{}, store.ErrGoModuleUnvalidated
			}
			return s.DB.GoModuleCatalogArtifact(ctx, i, repo.Name, request.Module, repo.SourceRevision, s.NativeMetadataBytes, admissions...)
		}
		if strings.HasPrefix(p, "go-mod/") {
			return s.DB.GoModFileArtifact(ctx, i, repo.Name, p, repo.SourceRevision, admissions...)
		}
		return s.DB.GoModuleProxyArtifact(ctx, i, repo.Name, p, repo.SourceRevision, admissions...)
	}
	if repo.Format == "maven" && path.Base(p) == "maven-metadata.xml" {
		return s.DB.MavenCatalogArtifact(ctx, i, repo.Name, p)
	}
	if repo.Format == "oci" {
		if strings.HasPrefix(p, "oci-catalog/") {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, strings.TrimPrefix(p, "oci-catalog/"), "oci", store.OCICatalogMedia)
		}
		image, kind, ref := parseOCIPath(p)
		if kind == "manifests" {
			return s.DB.OCIManifest(ctx, i, repo.Name, image, ref)
		}
	}
	if repo.Format == "pypi" && strings.HasPrefix(p, "pypi-catalog/") {
		return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, strings.TrimPrefix(p, "pypi-catalog/"), "pypi", store.PythonCatalogMedia)
	}
	if repo.Format == "npm" && strings.HasPrefix(p, "npm-catalog/") {
		return s.DB.NPMCatalogArtifact(ctx, i, repo.Name, strings.TrimPrefix(p, "npm-catalog/"))
	}
	if repo.Format == "npm" && p == store.NPMKeysPath {
		return s.DB.NPMProxyMetadataArtifact(ctx, i, repo.Name, p, store.NPMKeysMedia)
	}
	if _, _, ok := store.ParseNPMAttestationsPath(p); ok && repo.Format == "npm" {
		return s.DB.NPMProxyMetadataArtifact(ctx, i, repo.Name, p, store.NPMAttestationsMedia)
	}
	if repo.Format == "cargo" && strings.HasPrefix(p, "cargo-catalog/") {
		return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, strings.TrimPrefix(p, "cargo-catalog/"), "cargo", store.CargoCatalogMedia)
	}
	if repo.Format == "nuget" && strings.HasPrefix(p, "nuget-catalog/") {
		media := store.NuGetProxyCatalogMedia
		if strings.HasPrefix(p, "nuget-catalog/registration/") {
			media = store.NuGetRegistrationMedia
		}
		return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, strings.TrimPrefix(p, "nuget-catalog/"), "nuget", media)
	}
	if repo.Format == "composer" {
		if name, ok := strings.CutPrefix(p, "composer-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, "composer", store.ComposerCatalogMedia)
		}
		return s.DB.ComposerProxyArtifact(ctx, i, repo, p, "", s.NativeVersionLimit, s.NativeMetadataBytes, admissions)
	}
	if repo.Format == "cran" {
		if p == store.CRANProxyCatalogPath {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, "source", "cran", store.CRANProxyCatalogMedia)
		}
		return s.DB.CRANProxyArtifact(ctx, i, repo, p, "", admissions, nil)
	}
	if repo.Format == store.AnsibleFormat {
		if namespace, name, ok := store.ParseAnsibleProxyCatalogPath(p); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, namespace+"/"+name, store.AnsibleFormat, store.AnsibleProxyCatalogMedia)
		}
		if _, _, _, ok := store.ParseAnsibleProxyVersionPath(p); ok {
			return s.DB.AnsibleProxyVersionArtifact(ctx, i, repo, p)
		}
		return s.DB.AnsibleProxyArtifact(ctx, i, repo, p, nil, admissions)
	}
	if repo.Format == store.RubyGemsFormat {
		if p == store.RubyGemsProxyVersionsPath {
			return s.DB.RubyGemsProxyVersionsArtifact(ctx, i, repo)
		}
		if name, ok := strings.CutPrefix(p, store.RubyGemsFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.RubyGemsFormat, store.RubyGemsProxyCatalogMedia)
		}
		return s.DB.RubyGemsProxyArtifact(ctx, i, repo, p, "", admissions)
	}
	if repo.Format == store.TerraformFormat {
		if name, ok := strings.CutPrefix(p, store.TerraformFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.TerraformFormat, store.TerraformProxyCatalogMedia)
		}
		return s.DB.Artifact(ctx, i, repo.Name, p)
	}
	if repo.Format == store.SwiftFormat {
		if name, ok := strings.CutPrefix(p, store.SwiftFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.SwiftFormat, store.SwiftProxyCatalogMedia)
		}
		return s.DB.Artifact(ctx, i, repo.Name, p)
	}
	if repo.Format == store.LuaRocksFormat {
		if name, ok := strings.CutPrefix(p, store.LuaRocksFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.LuaRocksFormat, store.LuaRocksProxyCatalogMedia)
		}
		return s.DB.Artifact(ctx, i, repo.Name, p)
	}
	if repo.Format == store.ConanFormat {
		if name, ok := strings.CutPrefix(p, store.ConanFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.ConanFormat, store.ConanProxyCatalogMedia)
		}
		return s.DB.Artifact(ctx, i, repo.Name, p)
	}
	if store.EditorProxyFormat(repo.Format) {
		if repo.Format == store.VSIXFormat && p == store.VSIXCatalogPath {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, "default", store.VSIXFormat, store.VSIXCatalogMedia)
		}
		if name, ok := store.JetBrainsCatalogName(p); repo.Format == store.JetBrainsFormat && ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.JetBrainsFormat, store.JetBrainsCatalogMedia)
		}
		if name, ok := store.AgentPluginCatalogName(p); repo.Format == store.AgentPluginsFormat && ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.AgentPluginsFormat, store.AgentPluginCatalogMedia)
		}
		plan, _ := ctx.Value(editorProxyContextKey{}).(*store.EditorAdmission)
		return s.DB.EditorProxyArtifact(ctx, i, repo, p, plan, admissions)
	}
	if repo.Format == store.SkillsFormat {
		if slug, ok := store.ParseSkillsProxyCatalogPath(p); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, slug, store.SkillsFormat, store.SkillsProxyCatalogMedia)
		}
		return s.DB.Artifact(ctx, i, repo.Name, p)
	}
	if repo.Format == store.PubFormat {
		if name, ok := strings.CutPrefix(p, store.PubFormat+"-catalog/"); ok {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, name, store.PubFormat, store.PubProxyCatalogMedia)
		}
		return s.DB.PubProxyArtifact(ctx, i, repo, p, "", admissions)
	}
	if repo.Format == store.HelmFormat {
		if p == store.HelmProxyCatalogPath {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, "index", store.HelmFormat, store.HelmProxyCatalogMedia)
		}
		return s.DB.HelmProxyArtifact(ctx, i, repo, p, "", admissions)
	}
	if repo.Format == "conda" {
		if subdir, catalog := strings.CutPrefix(p, "conda-catalog/"); catalog {
			return s.DB.NativeCatalogArtifact(ctx, i, repo.Name, subdir, "conda", store.CondaProxyCatalogMedia)
		}
		plan, _ := ctx.Value(condaProxyContextKey{}).(*store.CondaProxyAdmission)
		if plan == nil {
			return store.Artifact{}, store.ErrSourceChanged
		}
		return s.DB.CondaProxyArtifact(ctx, i, repo, p, *plan, admissions, nil)
	}
	return s.DB.Artifact(ctx, i, repo.Name, p)
}

// Preserve directives across repeated header fields. A Vary wildcard
// applies even when an earlier field named a specific request header.
func joinedCacheHeaders(header http.Header) http.Header {
	h := header.Clone()
	for _, name := range []string{"Cache-Control", "Vary"} {
		h.Set(name, strings.Join(h.Values(name), ","))
	}
	for _, field := range strings.Split(h.Get("Vary"), ",") {
		if strings.TrimSpace(field) == "*" {
			h.Set("Vary", "*")
			break
		}
	}
	return h
}

func cachePolicy(h http.Header, repo store.Repository, lease store.Retrieval, status int) (int, int, error) {
	fresh, stale := repo.Settings.Cache.FreshSeconds, repo.Settings.Cache.StaleSeconds
	if status == 304 && h.Get("Cache-Control") == "" && h.Get("Expires") == "" {
		return lease.SourceFresh, lease.SourceStale, nil
	}
	// A max-age or s-maxage directive overrides Expires (RFC 9111 section
	// 5.3): CDNs often relay an origin's long-past Expires beside a current
	// max-age and Age.
	maxAge := false
	for _, part := range strings.Split(strings.ToLower(h.Get("Cache-Control")), ",") {
		bits := strings.SplitN(strings.TrimSpace(part), "=", 2)
		switch bits[0] {
		case "no-store":
			if !repo.Settings.Cache.AllowNoStore {
				return 0, 0, errors.New("upstream forbids storage")
			}
		case "no-cache":
			fresh = 0
			stale = 0
		case "must-revalidate", "proxy-revalidate":
			stale = 0
		case "max-age", "s-maxage":
			maxAge = true
			if len(bits) != 2 {
				fresh = 0
				continue
			}
			n, e := strconv.Atoi(strings.Trim(bits[1], `"`))
			if e != nil || n < 0 {
				fresh = 0
				continue
			}
			age, ageErr := strconv.Atoi(h.Get("Age"))
			if h.Get("Age") != "" && (ageErr != nil || age < 0) {
				fresh = 0
				continue
			}
			fresh = min(fresh, max(0, n-max(0, age)))
		}
	}
	if value := h.Get("Expires"); value != "" && !maxAge {
		// An invalid date, such as 0, means already expired.
		expires, e := http.ParseTime(value)
		if e != nil {
			fresh = 0
		} else {
			fresh = min(fresh, max(0, int(time.Until(expires).Seconds())))
		}
	}
	if strings.TrimSpace(h.Get("Vary")) == "*" {
		fresh = 0
		stale = 0
	}
	return fresh, stale, nil
}

// proxyFillLimit bounds a proxy fill that has outlived its reader (ADR 0198).
const proxyFillLimit = 30 * time.Minute

// fillOutlivingReader runs a proxy fill that outlives the reader who started
// it (ADR 0198). The reader waits for the fill and returns at once when it
// stops waiting. The fill keeps the reader's fill slot, which it releases
// when it ends, the lease it renews and its context's values, but not the
// reader's cancellation, and runs to completion within proxyFillLimit. A
// reader that gives up on a slow remote, as dnf does after 30 seconds
// without data, therefore finds the fill still running when it retries, and
// joins its lease instead of starting over. A fill still publishes nothing
// partial, and failed or abandoned remote transfers are recorded as before.
func (s *Server) fillOutlivingReader(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ended := make(chan error, 1)
	go func() {
		fill, cancel := context.WithTimeout(blob.WatchRoom(context.WithoutCancel(ctx)), proxyFillLimit)
		defer cancel()
		e := s.fillProxy(fill, i, repo, lease)
		s.fillSlots.release(i.Tenant)
		ended <- e
	}()
	select {
	case e := <-ended:
		return e
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) fillProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, stop, closeLease := keepLease(parent, s.ProxyLease, func(ctx context.Context) error { return s.DB.RenewRetrieval(ctx, i, lease, s.ProxyLease) }, nil)
	defer closeLease()
	e := s.fillProxyOnce(ctx, i, repo, lease)
	if errors.Is(e, store.ErrSourceChanged) {
		// A rejected revalidation cannot hold the current lease open. A changed
		// repository epoch already fences it; otherwise record a terminal failure.
		cleanup, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
		status := 0
		if errors.Is(e, store.ErrSourceRevalidation) {
			status = 304
		}
		_ = s.DB.CompleteRetrieval(cleanup, i, lease, store.RetrievalResult{Status: status, Failure: "source_revalidation_rejected"})
		done()
	}
	if cause := stop(); cause != nil {
		return cause
	}
	return e
}
func (s *Server) fillProxyOnce(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	if repo.Format == "conda" {
		return s.fillCondaProxy(parent, i, repo, lease)
	}
	if repo.Format == "composer" {
		return s.fillComposerProxy(parent, i, repo, lease)
	}
	if repo.Format == "cran" {
		return s.fillCRANProxy(parent, i, repo, lease)
	}
	if repo.Format == store.HelmFormat {
		return s.fillHelmProxy(parent, i, repo, lease)
	}
	if repo.Format == store.RubyGemsFormat {
		return s.fillRubyGemsProxy(parent, i, repo, lease)
	}
	if repo.Format == store.ConanFormat {
		return s.fillConanProxy(parent, i, repo, lease)
	}
	if repo.Format == store.TerraformFormat {
		return s.fillTerraformProxy(parent, i, repo, lease)
	}
	if repo.Format == store.SwiftFormat {
		return s.fillSwiftProxy(parent, i, repo, lease)
	}
	if repo.Format == store.LuaRocksFormat {
		return s.fillLuaRocksProxy(parent, i, repo, lease)
	}
	if repo.Format == store.GitLFSFormat {
		return s.fillGitLFSProxy(parent, i, repo, lease)
	}
	if repo.Format == store.PubFormat {
		return s.fillPubProxy(parent, i, repo, lease)
	}
	if store.EditorProxyFormat(repo.Format) {
		return s.fillEditorProxy(parent, i, repo, lease)
	}
	if repo.Format == store.NGCFormat {
		return s.fillNGCProxy(parent, i, repo, lease)
	}
	if repo.Format == store.MLFormat {
		return s.fillMLProxy(parent, i, repo, lease)
	}
	if repo.Format == store.SkillsFormat {
		return s.fillSkillsProxy(parent, i, repo, lease)
	}
	if repo.Format == store.HuggingFaceFormat {
		return s.fillHFProxy(parent, i, repo, lease)
	}
	if repo.Format == store.BazelFormat {
		return s.fillBazelProxy(parent, i, repo, lease)
	}
	if repo.Format == store.PuppetFormat {
		return s.fillPuppetProxy(parent, i, repo, lease)
	}
	if repo.Format == store.CocoaPodsFormat {
		return s.fillCocoaPodsProxy(parent, i, repo, lease)
	}
	if repo.Format == store.RPMFormat {
		return s.fillRPMProxy(parent, i, repo, lease)
	}
	if repo.Format == "apt" {
		return s.fillAPTProxy(parent, i, repo, lease)
	}
	if repo.Format == store.APKFormat {
		return s.fillAPKProxy(parent, i, repo, lease)
	}
	if repo.Format == store.HexFormat {
		return s.fillHexProxy(parent, i, repo, lease)
	}
	if repo.Format == store.P2Format {
		return s.fillP2Proxy(parent, i, repo, lease)
	}
	if repo.Format == store.BowerFormat {
		return s.fillBowerProxy(parent, i, repo, lease)
	}
	if repo.Format == store.VCSFormat {
		return s.fillVCSProxy(parent, i, repo, lease)
	}
	if repo.Format == store.OPKGFormat {
		return s.fillOPKGProxy(parent, i, repo, lease)
	}
	if repo.Format == store.VagrantFormat {
		return s.fillVagrantProxy(parent, i, repo, lease)
	}
	if repo.Format == store.NixFormat {
		return s.fillNixProxy(parent, i, repo, lease)
	}
	if repo.Format == store.ChefFormat {
		return s.fillChefProxy(parent, i, repo, lease)
	}
	if repo.Format == store.AnsibleFormat {
		return s.fillAnsibleProxy(parent, i, repo, lease)
	}
	if repo.Format == "go" {
		return s.fillGoModuleProxy(parent, i, repo, lease)
	}
	if repo.Format == "oci" {
		return s.fillOCIProxy(parent, i, repo, lease)
	}
	if repo.Format == "pypi" {
		return s.fillPythonProxy(parent, i, repo, lease)
	}
	if repo.Format == "npm" {
		return s.fillNPMProxy(parent, i, repo, lease)
	}
	if repo.Format == "cargo" {
		return s.fillCargoProxy(parent, i, repo, lease)
	}
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	config := repo.Settings.Upstream
	if config == nil {
		return store.ErrConflict
	}
	remotePath := lease.Path
	var nugetCoordinate store.NuGetProxyCoordinate
	if repo.Format == "nuget" {
		var err error
		nugetCoordinate, err = store.ParseNuGetProxyCoordinate(lease.Path)
		if err != nil {
			return s.DB.CompleteRetrieval(ctx, i, lease, store.RetrievalResult{Failure: "upstream_metadata_invalid"})
		}
		if nugetCoordinate.Registration {
			result := s.fetchNuGetRegistration(ctx, i, repo, nugetCoordinate.ID)
			if ctx.Err() != nil {
				result = store.RetrievalResult{Failure: "retrieval_cancelled"}
			}
			complete, done := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
			defer done()
			return s.DB.CompleteRetrieval(complete, i, lease, result)
		}
		remotePath = nugetUpstreamPath(nugetCoordinate)
	}
	credential, e := s.credential(i.Tenant, *config)
	if e != nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, store.RetrievalResult{Failure: "upstream_credential_authority"})
	}
	endpoint, e := upstream.New(*config, credential, s.PrivateUpstreamNetworks...)
	if e != nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, store.RetrievalResult{Failure: "upstream_authority_failure"})
	}

	defer endpoint.Close()
	var nugetBase *upstream.Config
	if repo.Format == "nuget" {
		nugetBase = repo.NuGetPackageBase()
		if nugetBase == nil {
			return s.DB.CompleteRetrieval(ctx, i, lease, store.RetrievalResult{Failure: "upstream_destination_rejected"})
		}
		if repo.Settings.NuGetServiceIndex {
			delivery, failure := s.nugetServiceIndexEndpoint(ctx, i.Tenant, endpoint, *nugetBase)
			if failure != "" {
				return s.DB.CompleteRetrieval(ctx, i, lease, store.RetrievalResult{Failure: failure})
			}
			endpoint = delivery
			defer endpoint.Close()
		}
	}
	result := store.RetrievalResult{FreshSeconds: repo.Settings.Cache.NegativeSeconds}
	validators := http.Header{}
	if repo.Format != "nuget" && lease.ETag != "" {
		validators.Set("If-None-Match", lease.ETag)
	}
	if repo.Format != "nuget" && lease.Modified != "" {
		validators.Set("If-Modified-Since", lease.Modified)
	}
	response, e := endpoint.Get(ctx, remotePath, validators)
	if e != nil {
		result.Failure = "transient_upstream_failure"
		if errors.Is(e, upstream.ErrDestination) || errors.Is(e, upstream.ErrRedirect) || errors.Is(e, upstream.ErrPath) {
			result.Failure = "upstream_authority_failure"
		}
	} else {
		defer response.Body.Close()
		result.Status = response.StatusCode
		switch response.StatusCode {
		case 200, 304:
			fresh, stale, err := cachePolicy(response.Header, repo, lease, response.StatusCode)
			result.FreshSeconds = fresh
			result.StaleSeconds = stale
			if err != nil {
				result.Failure = "upstream_cache_policy_failure"
				break
			}
			if encoding := response.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
				result.Failure = "unexpected_upstream_encoding"
				break
			}
			if len(response.Header.Get("ETag")) > 1024 || len(response.Header.Get("Last-Modified")) > 128 {
				result.Failure = "upstream_header_limit"
				break
			}
			result.ETag = response.Header.Get("ETag")
			result.Modified = response.Header.Get("Last-Modified")
			if response.StatusCode == 304 {
				if repo.Format == "nuget" {
					result.Failure = "upstream_revalidation_rejected"
				}
				break
			}
			if repo.Format == "nuget" {
				s.materializeNuGetProxy(ctx, i, repo, nugetCoordinate, endpoint, remotePath, nugetBase.URL, response, &result)
				break
			}
			metadataRequest := repo.Format == "maven" && path.Base(lease.Path) == "maven-metadata.xml"
			if metadataRequest && response.ContentLength > s.NativeMetadataBytes {
				result.Failure = "upstream_metadata_budget"
				break
			}
			var body io.Reader = response.Body
			if metadataRequest {
				body = io.LimitReader(response.Body, s.NativeMetadataBytes+1)
			}
			object, err := s.Blobs.Put(ctx, i.Tenant, body, "", response.ContentLength)
			if err != nil {
				result.Failure = "upstream_transfer_failure"
				break
			}
			result.Object = &object
			if metadataRequest {
				file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
				if err == nil {
					var data []byte
					data, err = io.ReadAll(io.LimitReader(file, s.NativeMetadataBytes+1))
					file.Close()
					if err == nil {
						_, err = parseMavenMetadata(data, lease.Path, s.NativeVersionLimit, s.NativeMetadataBytes)
					}
				}
				if err != nil {
					result.Object = nil
					result.Failure = "upstream_metadata_invalid"
					break
				}
			}
			verification := "not_applicable"
			if repo.Format == "maven" {
				verification = "checksum_unavailable"
				for _, algorithm := range []string{"sha256", "sha1"} {
					checksum, err := endpoint.Get(ctx, lease.Path+"."+algorithm, nil)
					if err != nil {
						result.Failure = "upstream_checksum_retrieval_failure"
						break
					}
					if checksum.StatusCode == 404 {
						checksum.Body.Close()
						continue
					}
					if checksum.StatusCode != 200 {
						checksum.Body.Close()
						result.Failure = "upstream_checksum_retrieval_failure"
						break
					}
					b, err := io.ReadAll(io.LimitReader(checksum.Body, 1025))
					checksum.Body.Close()
					if err != nil || len(b) > 1024 {
						result.Failure = "upstream_integrity_failure"
						break
					}
					file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
					if err != nil {
						result.Failure = "upstream_integrity_failure"
						break
					}
					hash := crypt.CompatibilityHash(algorithm)
					_, err = io.Copy(hash, file)
					file.Close()
					if err != nil || strings.TrimSpace(string(b)) != hex.EncodeToString(hash.Sum(nil)) {
						result.Failure = "upstream_integrity_failure"
						break
					}
					verification = algorithm + "_verified"
					break
				}
				if verification == "checksum_unavailable" && repo.Settings.Cache.RequireChecksum {
					result.Failure = "upstream_checksum_required"
				}
			}
			result.Metadata, _ = json.Marshal(map[string]any{"source_repository": repo.Name, "source_authority": config.URL, "source_path": lease.Path, "upstream_checksum": verification})
		case 404:
			negativeRepo := repo
			negativeRepo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
			fresh, _, err := cachePolicy(response.Header, negativeRepo, lease, 404)
			if err != nil {
				fresh = 0
			}
			result.FreshSeconds = fresh
		default:
			result.Failure = "upstream_rejected_request"
			if response.StatusCode >= 500 {
				result.Failure = "transient_upstream_failure"
			}
		}
	}
	if ctx.Err() != nil {
		result.Object = nil
		result.Failure = "retrieval_cancelled"
	}
	completeCtx := ctx
	var done context.CancelFunc
	if ctx.Err() != nil {
		completeCtx, done = context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
		defer done()
	}
	return s.DB.CompleteRetrieval(completeCtx, i, lease, result)
}
func (s *Server) guardResolved(ctx context.Context, i store.Identity, a resolvedArtifact) (store.Artifact, error) {
	var current store.Artifact
	var e error
	if a.ngc != nil {
		current, _, source, err := s.DB.NGCVersion(ctx, i, a.ngc.repo, a.ngc.model, a.ngc.file)
		if err == nil && (source.Name != a.source.Name || source.SourceRevision != a.source.SourceRevision) {
			err = store.ErrSourceChanged
		}
		return current, err
	}
	if a.ml != nil {
		current, source, err := s.DB.MLFile(ctx, i, a.ml.repo, a.ml.entity, a.ml.slot, a.ml.file)
		if err == nil && (source.Name != a.source.Name || source.SourceRevision != a.source.SourceRevision) {
			err = store.ErrSourceChanged
		}
		return current, err
	}
	if a.editorProxy != nil {
		return s.DB.EditorProxyArtifact(ctx, i, a.source, a.artifact.Path, a.editorProxy, a.admissions)
	}
	if (a.source.Format == store.JetBrainsFormat || a.source.Format == store.VSIXFormat || a.source.Format == store.AgentPluginsFormat) && len(a.groups) == 1 {
		group := a.groups[0]
		selectArtifact := s.DB.JetBrainsArtifact
		if a.source.Format == store.VSIXFormat {
			selectArtifact = s.DB.VSIXArtifact
		} else if a.source.Format == store.AgentPluginsFormat {
			selectArtifact = s.DB.AgentPluginArtifact
		}
		current, source, err := selectArtifact(ctx, i, store.Repository{Name: group, Mode: "group", SourceRevision: a.groupRevisions[group]}, a.artifact.Path)
		if err != nil {
			return current, err
		}
		if source.Name != a.source.Name || source.SourceRevision != a.source.SourceRevision {
			return current, store.ErrSourceChanged
		}
		return current, nil
	}
	if a.source.Format == store.GitLFSFormat && len(a.groups) == 1 {
		group := a.groups[0]
		selected, err := s.DB.GitLFSGroupSelect(ctx, i, group, a.artifact.Digest, a.groupRevisions[group], a.admissions, a.gitLFSUnavailable)
		if errors.Is(err, store.ErrGitLFSMemberUnavailable) {
			// A member passed over during the transfer may no longer be.
			return current, store.ErrSourceChanged
		}
		if err != nil {
			return current, err
		}
		if selected.Fetch || selected.Source.Name != a.source.Name || selected.Source.SourceRevision != a.source.SourceRevision ||
			selected.Artifact.Digest != a.artifact.Digest || selected.Artifact.Size != a.artifact.Size {
			return current, store.ErrSourceChanged
		}
		return selected.Artifact, nil
	}
	if a.cargo != nil {
		if a.cargo.proxy != nil {
			return s.DB.CargoProxyDownload(ctx, i, a.source.Name, a.cargo.name, a.cargo.version,
				a.source.SourceRevision, *a.cargo.proxy, a.cargo.group, a.admissions...)
		}
		current, source, err := s.DB.CargoDownload(ctx, i, a.cargo.repository, a.cargo.name, a.cargo.version, a.cargo.group)
		if err != nil {
			return current, err
		}
		if source.Name != a.source.Name || source.SourceRevision != a.source.SourceRevision || current.Digest != a.artifact.Digest {
			return current, store.ErrConflict
		}
		return current, nil
	}
	if a.composerProxy != nil {
		current, err := s.DB.ComposerProxyArtifact(ctx, i, a.source, a.artifact.Path, a.composerProxy.catalogDigest,
			s.NativeVersionLimit, s.NativeMetadataBytes, a.admissions)
		if err != nil {
			return current, err
		}
		// Served through a group, the group's review applies too.
		return current, s.guardGroupReview(ctx, i, a.groups, current)
	}
	if a.cranProxy != nil {
		if len(a.groups) != len(a.groupRevisions) {
			return current, store.ErrSourceChanged
		}
		return s.DB.CRANProxyArtifact(ctx, i, a.source, a.artifact.Path, a.cranProxy.CatalogDigest, a.admissions, a.groupRevisions)
	}
	if a.helmProxy != nil {
		current, err := s.DB.HelmProxyArtifact(ctx, i, a.source, a.artifact.Path, a.helmProxy.CatalogDigest, a.admissions)
		if err != nil {
			return current, err
		}
		// Served through a group, the group's review applies too.
		return current, s.guardGroupReview(ctx, i, a.groups, current)
	}
	if a.pubProxy != nil {
		return s.DB.PubProxyArtifact(ctx, i, a.source, a.artifact.Path, a.pubProxy.CatalogDigest, a.admissions)
	}
	if a.rubyGemsProxy != nil {
		current, err := s.DB.RubyGemsProxyArtifact(ctx, i, a.source, a.artifact.Path, a.rubyGemsProxy.CatalogDigest, a.admissions)
		if err != nil {
			return current, err
		}
		// Served through a group, the group's review applies too.
		return current, s.guardGroupReview(ctx, i, a.groups, current)
	}
	if a.ansibleProxy != nil {
		return s.DB.AnsibleProxyArtifact(ctx, i, a.source, a.artifact.Path, a.ansibleProxy, a.admissions)
	}
	if a.condaGroupView.Digest != "" {
		group := a.groups[0]
		path := a.artifact.Path
		if a.condaProxy != nil {
			_, coordinate, ok := store.ParseCondaProxyPinnedPath(path)
			if !ok {
				return store.Artifact{}, store.ErrConflict
			}
			path = coordinate.Path()
		}
		selection, err := s.DB.CondaGroupSelect(ctx, i, group, path, a.condaGroupView, a.groupRevisions[group], s.NativeVersionLimit,
			a.admissions, true)
		if err != nil {
			return selection.Artifact, err
		}
		if selection.Source.Name != a.source.Name || selection.Source.SourceRevision != a.source.SourceRevision ||
			(selection.Proxy == nil) != (a.condaProxy == nil) {
			return selection.Artifact, store.ErrSourceChanged
		}
		if selection.Artifact.Path != a.artifact.Path || selection.Artifact.Digest != a.artifact.Digest {
			return selection.Artifact, store.ErrCondaSnapshotChanged
		}
		return selection.Artifact, nil
	}
	if a.condaProxy != nil {
		return s.DB.CondaProxyArtifact(ctx, i, a.source, a.artifact.Path, *a.condaProxy, a.admissions, a.condaProxyChannel)
	}
	snapshot := store.SourceSnapshot{Repository: a.source.Name, Revision: a.source.SourceRevision, Groups: a.groupRevisions}
	if a.source.Format == "go" {
		endpoint := a.source.Name
		if len(a.groups) > 0 {
			endpoint = a.groups[0]
		}
		var source store.Repository
		if a.goLatest {
			admissions := append(append([]store.NativeAdmission{}, a.admissions...), a.goMetadataAdmissions...)
			current, source, e = s.DB.GoModuleLatestSelectionAtRevision(ctx, i, endpoint, a.artifact.Path, snapshot, s.NativeVersionLimit, s.NativeMetadataBytes, admissions...)
		} else {
			current, source, e = s.DB.GoModuleSelectionAtRevision(ctx, i, endpoint, a.artifact.Path, snapshot, a.admissions...)
		}
		if e != nil {
			return current, e
		}
		if source.Name != a.source.Name || current.Digest != a.artifact.Digest {
			return current, store.ErrConflict
		}
		return current, nil
	}
	if a.source.Format == "nuget" && len(a.groups) == 1 {
		current, e = s.DB.NuGetGroupArtifact(ctx, i, a.groups[0], snapshot, a.artifact.Path, s.NativeVersionLimit, s.NativeMetadataBytes, a.admissions...)
	} else if (a.source.Format == "composer" || a.source.Format == "cran") && len(a.groups) == 1 {
		group := a.groups[0]
		read := s.DB.ComposerGroupArtifact
		if a.source.Format == "cran" {
			read = s.DB.CRANGroupArtifact
		}
		current, source, err := read(ctx, i, group, a.artifact.Path, a.artifact.Digest, a.groupRevisions[group])
		if err != nil {
			return current, err
		}
		if source.Name != a.source.Name || source.SourceRevision != a.source.SourceRevision {
			return current, store.ErrSourceChanged
		}
		return current, nil
	} else if a.source.Format == "nuget" && a.source.Mode == "proxy" {
		current, e = s.DB.NuGetProxyArtifact(ctx, i, a.source.Name, a.artifact.Path, a.source.SourceRevision, a.admissions...)
	} else if a.ociRef != "" {
		endpoint := a.source.Name
		if len(a.groups) > 0 {
			endpoint = a.groups[0]
		}
		_, kind, _ := parseOCIPath(a.artifact.Path)
		var source store.Repository
		current, source, e = s.DB.OCISelectionAtRevision(ctx, i, endpoint, a.ociImage, kind, a.ociRef, snapshot, a.admissions...)
		if e != nil {
			return current, e
		}
		if source.Name != a.source.Name || current.Digest != a.artifact.Digest {
			return current, store.ErrConflict
		}
		return current, nil
	} else if a.source.Format == store.RubyGemsFormat && a.source.Mode == "proxy" && a.artifact.Path == store.RubyGemsProxyVersionsPath {
		// The upstream versions index is metadata, as catalogs are: review
		// applies to the gems it names, which the info files and downloads
		// check, not to the index clients need to find them.
		current, e = s.DB.RubyGemsProxyVersionsArtifact(ctx, i, a.source)
	} else {
		current, e = s.DB.ArtifactSelection(ctx, i, a.source.Name, a.artifact.Path, snapshot)
	}
	if e != nil {
		return current, e
	}
	if current.Digest != a.artifact.Digest {
		return current, store.ErrConflict
	}
	if a.source.Mode == "proxy" {
		entry, e := s.DB.Retrieval(ctx, i, a.source.Name, a.artifact.Path, a.source.SourceRevision)
		if e != nil {
			return current, e
		}
		if entry.State == "negative" {
			return current, store.ErrNotFound
		}
		if entry.State == "failed" && !entry.StalePermitted() {
			return current, errUpstream
		}
	}
	return current, s.guardGroupReview(ctx, i, a.groups, current)
}

// guardGroupReview refuses an artifact served through a group that requires
// review unless the artifact is allowed.
func (s *Server) guardGroupReview(ctx context.Context, i store.Identity, groups []string, current store.Artifact) error {
	for _, name := range groups {
		group, err := s.DB.Repository(ctx, i, name)
		if err != nil {
			return err
		}
		if group.RequireReview && current.Decision != "allowed" {
			return store.ErrReviewRequired
		}
	}
	return nil
}

func forceRefresh(r *http.Request) bool {
	value := strings.ToLower(r.Header.Get("Cache-Control"))
	return strings.Contains(value, "no-cache") || strings.Contains(value, "max-age=0")
}
