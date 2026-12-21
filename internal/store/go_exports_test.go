// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
)

func goExportManifestFixture(t testing.TB) (GoExportManifest, []byte, string, crypt.JournalEvent) {
	t.Helper()
	as := goArtifactFixture()
	meta, err := ValidateGoModuleArtifact(as[0])
	if err != nil {
		t.Fatal(err)
	}
	m := GoExportManifest{Profile: GoExportProfile, Tenant: "export-team", Repository: "owned", Module: meta.Module, Version: meta.Version, RequireReview: true, Access: "restricted", PreparedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), ObservedJournal: crypt.JournalAnchor{Tenant: "export-team"}, PolicyScope: "historical source decisions; not destination admission"}
	for n, a := range as {
		m.Artifacts = append(m.Artifacts, GoExportArtifact{Path: a.Path, Digest: a.Digest, Size: int64(n + 1), MediaType: a.MediaType, Metadata: bytes.Clone(a.Metadata), CreatedAt: m.PreparedAt, Decision: "allowed", DecisionVersion: 1, Lifecycle: ArtifactState{Repository: m.Repository, Path: a.Path}})
	}
	raw, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("d", 64)
	payload, err := json.Marshal(map[string]any{"tenant": m.Tenant, "sequence": 7, "kind": "go.export.created", "data": map[string]any{"id": id, "repository": m.Repository, "module": m.Module, "version": m.Version, "source_revision": m.SourceRevision, "manifest": blob.Object{Digest: crypt.Digest(raw), Size: int64(len(raw))}, "created_sequence": 7}})
	if err != nil {
		t.Fatal(err)
	}
	event := crypt.JournalEvent{Sequence: 7, Payload: string(payload), PreviousHash: strings.Repeat("e", 64)}
	event.Hash = crypt.Digest([]byte(event.PreviousHash + "\n" + event.Payload))
	return m, raw, id, event
}

func TestGoExportManifestCanonicalShapeAndHistoricalPolicy(t *testing.T) {
	for _, scenario := range []string{"original", "duplicate", "alias", "unknown", "null", "trailing", "no-newline", "invalid-json", "oversize", "wrong-profile", "claimed-admission", "claimed-authority", "claimed-closure", "wrong-order", "missing-item", "wrong-path", "wrong-media", "bad-digest", "big-zip", "big-mod", "big-info", "big-metadata", "wrong-bundle", "denied", "missing-approval", "invalid-policy-version", "wrong-lifecycle", "deleted", "big-actor", "wrong-anchor"} {
		t.Run(scenario, func(t *testing.T) {
			m, raw, _, _ := goExportManifestFixture(t)
			encoded := false
			switch scenario {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"profile":`), []byte(`"profile":"ignored","profile":`), 1)
			case "alias":
				raw = bytes.Replace(raw, []byte(`"profile":`), []byte(`"Profile":`), 1)
			case "unknown":
				raw = bytes.Replace(raw, []byte(`"profile":`), []byte(`"unknown":true,"profile":`), 1)
			case "null":
				raw = bytes.Replace(raw, []byte(`"require_review":true`), []byte(`"require_review":null`), 1)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			case "no-newline":
				raw = bytes.TrimSuffix(raw, []byte("\n"))
			case "invalid-json":
				raw = []byte("not-json")
			case "oversize":
				raw = bytes.Repeat([]byte("x"), MaxGoExportManifest+1)
			default:
				encoded = true
				switch scenario {
				case "wrong-profile":
					m.Profile = "other"
				case "claimed-admission":
					m.CurrentRegistryAdmission = true
				case "claimed-authority":
					m.ChecksumAuthority = true
				case "claimed-closure":
					m.DependencyClosure = true
				case "wrong-order":
					m.Artifacts[0], m.Artifacts[1] = m.Artifacts[1], m.Artifacts[0]
				case "missing-item":
					m.Artifacts = m.Artifacts[:2]
				case "wrong-path":
					m.Artifacts[0].Path += "/other"
				case "wrong-media":
					m.Artifacts[0].MediaType = "text/html"
				case "bad-digest":
					m.Artifacts[0].Digest = "bad"
				case "big-zip":
					m.Artifacts[0].Size = 512<<20 + 1
				case "big-mod":
					m.Artifacts[1].Size = gomodule.MaxGoMod + 1
				case "big-info":
					m.Artifacts[2].Size = gomodule.MaxVersionInfo + 1
				case "big-metadata":
					m.Artifacts[0].Metadata = json.RawMessage(`{"padding":"` + strings.Repeat("x", MaxGoModuleMetadata) + `"}`)
				case "wrong-bundle":
					m.Artifacts[0].Metadata = json.RawMessage(`{}`)
				case "denied":
					m.Artifacts[0].Decision = "denied"
				case "missing-approval":
					m.Artifacts[0].Decision = "unassessed"
				case "invalid-policy-version":
					m.Artifacts[0].DecisionVersion = -1
				case "wrong-lifecycle":
					m.Artifacts[0].Lifecycle.Path = "other"
				case "deleted":
					m.Artifacts[0].Lifecycle.Deleted = true
				case "big-actor":
					m.Artifacts[0].Lifecycle.Actor = strings.Repeat("x", 257)
				case "wrong-anchor":
					m.ObservedJournal.Tenant = "other"
				}
			}
			if encoded {
				var err error
				raw, err = json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, '\n')
			}
			got, err := ParseGoExportManifest(raw)
			if scenario == "original" {
				if err != nil || !reflect.DeepEqual(got, m) {
					t.Fatal("original canonical manifest rejected", err)
				}
			} else if err == nil || got.Profile != "" {
				t.Fatal("invalid manifest exposed partial historical policy", scenario, err)
			}
		})
	}
}

func TestGoExportManifestBindsExactOriginalCreationEvent(t *testing.T) {
	for _, scenario := range []string{"original", "wrong-tenant", "wrong-repository", "wrong-coordinate", "wrong-id", "wrong-kind", "wrong-source", "wrong-sequence", "wrong-digest", "wrong-size", "duplicate-manifest", "manifest-alias", "missing-digest", "changed-link", "changed-manifest"} {
		t.Run(scenario, func(t *testing.T) {
			m, raw, id, event := goExportManifestFixture(t)
			tenant, repo, c := m.Tenant, m.Repository, gomodule.Coordinate{Module: m.Module, Version: m.Version}
			rehash := true
			switch scenario {
			case "wrong-tenant":
				tenant = "other"
			case "wrong-repository":
				repo = "other"
			case "wrong-coordinate":
				c.Version = "v1.1.0"
			case "wrong-id":
				id = strings.Repeat("a", 64)
			case "wrong-kind":
				event.Payload = strings.Replace(event.Payload, "go.export.created", "go.export.changed", 1)
			case "wrong-source":
				event.Payload = strings.Replace(event.Payload, `"source_revision":0`, `"source_revision":1`, 1)
			case "wrong-sequence":
				event.Payload = strings.Replace(event.Payload, `"created_sequence":7`, `"created_sequence":8`, 1)
			case "wrong-digest":
				event.Payload = strings.Replace(event.Payload, crypt.Digest(raw), strings.Repeat("a", 64), 1)
			case "wrong-size":
				event.Payload = strings.Replace(event.Payload, `"size":`, `"size":1,"ignored_size":`, 1)
			case "duplicate-manifest":
				event.Payload = strings.Replace(event.Payload, `"manifest":`, `"manifest":{},"manifest":`, 1)
			case "manifest-alias":
				event.Payload = strings.Replace(event.Payload, `"manifest":`, `"Manifest":{},"manifest":`, 1)
			case "missing-digest":
				event.Payload = strings.Replace(event.Payload, `"digest":`, `"omitted":`, 1)
			case "changed-link":
				event.Hash = strings.Repeat("f", 64)
				rehash = false
			case "changed-manifest":
				raw = bytes.Replace(raw, []byte(`"decision_version":1`), []byte(`"decision_version":2`), 1)
			}
			if rehash {
				event.Hash = crypt.Digest([]byte(event.PreviousHash + "\n" + event.Payload))
			}
			got, err := BindGoExportManifest(raw, tenant, repo, id, c, event)
			if scenario == "original" {
				if err != nil || !reflect.DeepEqual(got, m) {
					t.Fatal(err)
				}
			} else if err == nil || got.Profile != "" {
				t.Fatal("detached manifest admitted", scenario, err)
			}
		})
	}
}

func TestGoExportManifestBindsOnlyCompleteReplicaRoutes(t *testing.T) {
	m, hosted, id, event := goExportManifestFixture(t)
	if bytes.Contains(hosted, []byte("replication_sources")) {
		t.Fatal("ordinary hosted export changed")
	}
	first, second := strings.Repeat("1", 64), strings.Repeat("2", 64)
	m.Profile = GoReplicaExportProfile
	m.ReplicationSources = []string{first, second}
	raw, err := m.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseGoExportManifest(raw)
	if err != nil || !reflect.DeepEqual(got.ReplicationSources, m.ReplicationSources) {
		t.Fatal("lost the order of the route", err)
	}
	if _, err := BindGoExportManifest(raw, m.Tenant, m.Repository, id, m.Publication().Coordinate, event); err == nil {
		t.Fatal("hosted event admitted a replica route")
	}
	var over []string
	for n := 0; n <= ReplicationOriginHops; n++ {
		over = append(over, crypt.Digest([]byte{byte(n)}))
	}
	m.ReplicationSources = over[:ReplicationOriginHops]
	if _, err := m.Bytes(); err != nil {
		t.Fatal("maximum route", err)
	}
	for _, tc := range []struct {
		profile string
		sources []string
	}{
		{GoExportProfile, []string{first}},
		{GoReplicaExportProfile, nil},
		{GoReplicaExportProfile, []string{first, second, first}},
		{GoReplicaExportProfile, []string{"https://example.invalid/feed/"}},
		{GoReplicaExportProfile, []string{strings.Repeat("A", 64)}},
		{GoReplicaExportProfile, over},
	} {
		m.Profile, m.ReplicationSources = tc.profile, tc.sources
		bad, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseGoExportManifest(append(bad, '\n')); err == nil {
			t.Fatal("invalid replication route", tc)
		}
	}
}

func FuzzGoExportManifest(f *testing.F) {
	m, raw, id, event := goExportManifestFixture(f)
	f.Add(raw)
	f.Add([]byte(`{"profile":null}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64<<10 {
			return
		}
		got, err := ParseGoExportManifest(body)
		if err == nil {
			canonical, e := got.Bytes()
			if e != nil || !bytes.Equal(canonical, body) {
				t.Fatal("accepted ambiguous manifest")
			}
		} else if got.Profile != "" {
			t.Fatal("partial manifest")
		}
		bound, err := BindGoExportManifest(body, m.Tenant, m.Repository, id, gomodule.Coordinate{Module: m.Module, Version: m.Version}, event)
		if err == nil && (crypt.Digest(body) != crypt.Digest(raw) || bound.Profile != GoExportProfile) {
			t.Fatal("detached bytes attributed")
		}
	})
}

func TestGoRetiredExportProfileRequiresWithdrawalWithoutPurge(t *testing.T) {
	for _, tc := range []string{"retired", "still-live", "missing-digest", "future-retirement", "missing-time", "purged-sibling", "purge-time", "replica", "live-profile", "missing-review"} {
		t.Run(tc, func(t *testing.T) {
			m, _, _, _ := goExportManifestFixture(t)
			m.Profile = GoRetiredExportProfile
			m.ObservedJournal.Sequence, m.ObservedJournal.Hash = 3, strings.Repeat("e", 64)
			state := &m.Artifacts[1].Lifecycle
			state.Deleted, state.Digest, state.Revision, state.ChangeSequence, state.ChangedAt = true, m.Artifacts[1].Digest, 1, 3, &m.PreparedAt
			switch tc {
			case "still-live":
				state.Deleted = false
			case "missing-digest":
				state.Digest = ""
			case "future-retirement":
				state.ChangeSequence++
			case "missing-time":
				state.ChangedAt = nil
			case "purged-sibling":
				m.Artifacts[0].Lifecycle.Purged = true
			case "purge-time":
				state.PurgedAt = &m.PreparedAt
			case "replica":
				m.ReplicationSources = []string{strings.Repeat("b", 64)}
			case "live-profile":
				m.Profile = GoExportProfile
			case "missing-review":
				m.Artifacts[2].Decision = "unassessed"
			}
			raw, err := m.Bytes()
			if tc != "retired" {
				if err == nil || len(raw) != 0 {
					t.Fatal("invalid historical manifest accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseGoExportManifest(raw); err != nil {
				t.Fatal(err)
			}
			set := GoExportSetManifest{Profile: GoExportSetProfile, Tenant: m.Tenant, ObservedJournal: m.ObservedJournal, PreparedAt: m.PreparedAt, Entries: []GoExportManifest{m}, DeclaredArtifactBytes: 6, PolicyScope: goExportSetPolicyScope}
			if _, err := set.Bytes(); err == nil {
				t.Fatal("retired version accepted in a live set")
			}
		})
	}
}
