// SPDX-License-Identifier: BUSL-1.1
package management

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// ManifestVersion is the version of the form of a tenant's manifest. Version 1
// describes a single repository (repository-plan).
const ManifestVersion = 2

// MaxManifestBytes bounds a manifest.
const MaxManifestBytes = 4 << 20

// Manifest says how a tenant should be configured (ADR 0265). What it does not
// name is left as it is, and what it names with null should not exist.
type Manifest struct {
	Tenant       string
	Repositories map[string]map[string]any
	Sections     map[string]map[string]any
	Documents    map[string]any
}

// section is a set of named things that the API lists, replaces and, in part,
// deletes. fields are those that a manifest can have; the API adds others.
type section struct {
	name, path, key string
	fields          []string
	deletable       bool
}

var sections = []section{
	{name: "templates", path: "/api/v1/templates", key: "name", fields: []string{"definition", "labels", "access"}, deletable: true},
	{name: "release_stages", path: "/api/v1/release-stages", key: "name", fields: []string{"position", "required_approvals", "targets", "required_evidence"}},
	{name: "notification_endpoints", path: "/api/v1/notifications/endpoints", key: "name", fields: []string{"upstream", "events", "repositories"}, deletable: true},
	{name: "queues", path: "/api/v1/jobs/queues", key: "queue", fields: []string{"capacity", "max_running", "max_attempts", "retry_seconds", "retry_max_seconds"}},
	{name: "workload_identities", path: "/api/v1/workload-identities", key: "name", fields: []string{"issuer", "audience", "public_keys", "discover_keys", "networks", "claims", "actor", "role", "max_ttl_seconds", "enabled"}},
}

// documents are single settings of a tenant.
var documents = []section{
	{name: "scim_roles", path: "/api/v1/scim/roles", fields: []string{"mappings"}},
	{name: "oidc", path: "/api/v1/oidc", fields: []string{"issuer", "client_id", "client_secret_ref", "scopes", "actor_claim", "groups_claim", "role_mappings", "max_session_seconds", "networks", "require_mfa", "enabled"}},
	{name: "saml", path: "/api/v1/saml", fields: []string{"idp_metadata_url", "actor_attribute", "groups_attribute", "role_mappings", "max_session_seconds", "networks", "require_encrypted_assertions", "enabled"}},
	{name: "directory", path: "/api/v1/directory", fields: []string{"config", "enabled"}},
}

// identity are the fields that a repository keeps for ever.
var identity = []string{"format", "mode", "access"}

// ownSettings are parts of a repository's settings with an address of their own.
var ownSettings = []string{"quota", "signature_policy", "vulnerability_policy"}

var (
	retentionFields = []string{"min_age_seconds", "keep_last", "protect_tagged", "min_idle_seconds", "enabled"}
	purgeFields     = []string{"interval_seconds", "retired_seconds", "max_targets", "enabled"}
)

// ParseManifest reads a manifest and refuses what it does not know.
func ParseManifest(raw []byte) (*Manifest, error) {
	if len(raw) > MaxManifestBytes {
		return nil, errors.New("the manifest is larger than 4 MiB")
	}
	if !jsontext.Value(raw).IsValid() {
		return nil, errors.New("the manifest is not one JSON document that names everything once")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var top map[string]any
	if err := decoder.Decode(&top); err != nil || top == nil {
		return nil, errors.New("the manifest is not a JSON object")
	}
	m := &Manifest{Repositories: map[string]map[string]any{}, Sections: map[string]map[string]any{}, Documents: map[string]any{}}
	version, _ := top["version"].(json.Number)
	m.Tenant, _ = top["tenant"].(string)
	if version != "2" || !ValidRepositoryName(m.Tenant) {
		return nil, errors.New("a manifest has version 2 and names its tenant")
	}
	for _, key := range slices.Sorted(maps.Keys(top)) {
		value := top[key]
		at := func(list []section) int { return slices.IndexFunc(list, func(s section) bool { return s.name == key }) }
		switch n, d := at(sections), at(documents); {
		case key == "version" || key == "tenant":
		case key == "repositories":
			repositories, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("repositories is not an object")
			}
			for _, name := range slices.Sorted(maps.Keys(repositories)) {
				repository, err := parseRepository(name, repositories[name])
				if err != nil {
					return nil, fmt.Errorf("repositories/%s: %w", name, err)
				}
				m.Repositories[name] = repository
			}
		case n >= 0:
			items, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New(key + " is not an object")
			}
			for name, item := range items {
				if !ValidRepositoryName(name) {
					return nil, fmt.Errorf("%s: %q is not a name", key, name)
				}
				if item == nil && !sections[n].deletable {
					return nil, fmt.Errorf("%s/%s cannot be deleted", key, name)
				}
				if err := only(item, sections[n].fields); err != nil {
					return nil, fmt.Errorf("%s/%s: %w", key, name, err)
				}
			}
			m.Sections[key] = items
		case d >= 0:
			if err := only(value, documents[d].fields); err != nil || value == nil {
				return nil, fmt.Errorf("%s: %w", key, cmp.Or(err, errors.New("it can be disabled, not deleted")))
			}
			m.Documents[key] = value
		default:
			return nil, fmt.Errorf("a manifest has no %q", key)
		}
	}
	return m, nil
}

func parseRepository(name string, value any) (map[string]any, error) {
	r, ok := value.(map[string]any)
	if !ok || !ValidRepositoryName(name) {
		return nil, errors.New("a repository has a name and an object; cratectl removes one through its lifecycle")
	}
	for key, value := range map[string]string{"mode": "hosted", "access": "tenant"} {
		if r[key] == nil {
			r[key] = value
		}
	}
	for _, key := range identity {
		if text, _ := r[key].(string); text == "" {
			return nil, errors.New(key + " is missing")
		}
	}
	if review, named := r["require_review"]; named {
		if _, ok := review.(bool); !ok {
			return nil, errors.New("require_review is true or false")
		}
	}
	for key, value := range r {
		part := slices.IndexFunc(repositoryParts, func(p repositoryPart) bool { return p.name == key })
		if part < 0 {
			if !slices.Contains(identity, key) && key != "require_review" {
				return nil, fmt.Errorf("a repository has no %q", key)
			}
			continue
		}
		normal, err := repositoryParts[part].normal(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		r[key] = normal
	}
	return r, nil
}

// only refuses fields that are not among those named.
func only(value any, fields []string) error {
	if value == nil {
		return nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return errors.New("not an object")
	}
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if !slices.Contains(fields, key) {
			return fmt.Errorf("there is no %q", key)
		}
	}
	return nil
}

// picked returns the named fields of an object that have a value.
func picked(value any, fields []string) any {
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for _, key := range fields {
		if !empty(object[key]) {
			out[key] = object[key]
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// empty reports a value that says as much as a missing one.
func empty(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case json.Number:
		f, err := v.Float64()
		return err == nil && f == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		for _, item := range v {
			if !empty(item) {
				return false
			}
		}
		return true
	}
	return false
}

// same compares two values. A field that is empty on one side may be missing on
// the other, because the API leaves out what is not set.
func same(a, b any) bool {
	if empty(a) || empty(b) {
		return empty(a) && empty(b)
	}
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return false
		}
		for key := range x {
			if !same(x[key], y[key]) {
				return false
			}
		}
		for key := range y {
			if _, seen := x[key]; !seen && !empty(y[key]) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		return ok && slices.EqualFunc(x, y, same)
	case json.Number:
		y, ok := b.(json.Number)
		if x == y || !ok {
			return ok
		}
		p, e1 := strconv.ParseFloat(string(x), 64)
		q, e2 := strconv.ParseFloat(string(y), 64)
		return e1 == nil && e2 == nil && p == q && strings.ContainsAny(string(x)+string(y), ".eE")
	}
	return a == b
}

// names returns a sorted list of different names, in lower case if they are teams.
func names(value any, lower bool) ([]any, error) {
	list, ok := value.([]any)
	if value != nil && !ok {
		return nil, errors.New("not a list")
	}
	out := []any{}
	for _, item := range list {
		text, _ := item.(string)
		if text == "" {
			return nil, errors.New("a name is missing")
		}
		if lower {
			text = strings.ToLower(text)
		}
		out = append(out, text)
	}
	slices.SortFunc(out, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	for n := range out {
		if n > 0 && out[n] == out[n-1] {
			return nil, fmt.Errorf("%q is there twice", out[n])
		}
	}
	return out, nil
}

func asIs(fields ...string) func(any) (any, error) {
	return func(value any) (any, error) {
		if len(fields) == 0 {
			if _, ok := value.(map[string]any); value != nil && !ok {
				return nil, errors.New("not an object")
			}
			return value, nil
		}
		return value, only(value, fields)
	}
}

func normalSettings(value any) (any, error) {
	settings, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	for _, key := range ownSettings {
		if _, named := settings[key]; named {
			return nil, fmt.Errorf("name %s beside settings", key)
		}
	}
	return settings, nil
}

func normalLabels(value any) (any, error) {
	labels, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	for key, value := range labels {
		if _, ok := value.(string); !ok {
			return nil, fmt.Errorf("%q has no text", key)
		}
	}
	return labels, nil
}

func normalOwners(value any) (any, error) {
	if err := only(value, []string{"actors", "teams"}); err != nil || value == nil {
		return nil, cmp.Or(err, errors.New("not an object"))
	}
	owners := value.(map[string]any)
	actors, err := names(owners["actors"], false)
	if err != nil {
		return nil, err
	}
	teams, err := names(owners["teams"], true)
	return map[string]any{"actors": actors, "teams": teams}, err
}

// subject names who a grant is for.
func subject(grant map[string]any) string {
	if team, _ := grant["team"].(string); team != "" {
		return "team " + team
	}
	actor, _ := grant["actor"].(string)
	return "actor " + actor
}

func normalGrants(value any) (any, error) {
	list, ok := value.([]any)
	if !ok {
		return nil, errors.New("not a list")
	}
	out, seen := []any{}, map[string]bool{}
	for _, item := range list {
		if err := only(item, []string{"actor", "team", "read", "write"}); err != nil || item == nil {
			return nil, cmp.Or(err, errors.New("a grant is not an object"))
		}
		grant := item.(map[string]any)
		actor, _ := grant["actor"].(string)
		team, _ := grant["team"].(string)
		read, _ := grant["read"].(bool)
		write, _ := grant["write"].(bool)
		if (actor == "") == (team == "") || !read {
			return nil, errors.New("a grant names an actor or a team and gives read, and write if you like")
		}
		normal := map[string]any{"read": read, "write": write}
		if actor != "" {
			normal["actor"] = actor
		} else {
			normal["team"] = strings.ToLower(team)
		}
		if seen[subject(normal)] {
			return nil, fmt.Errorf("the %s has two grants", subject(normal))
		}
		seen[subject(normal)] = true
		out = append(out, normal)
	}
	slices.SortFunc(out, func(a, b any) int {
		return strings.Compare(subject(a.(map[string]any)), subject(b.(map[string]any)))
	})
	return out, nil
}

func normalSelectors(value any) (any, error) {
	actors, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("not an object of actors")
	}
	out := map[string]any{}
	for actor, list := range actors {
		items, ok := list.([]any)
		if !ok || !ValidRepositoryName(actor) {
			return nil, fmt.Errorf("%q is not an actor with a list", actor)
		}
		normal := []any{}
		for _, item := range items {
			if err := only(item, []string{"selector", "write"}); err != nil || item == nil {
				return nil, cmp.Or(err, errors.New("a selector is not an object"))
			}
			selector, _ := item.(map[string]any)["selector"].(string)
			write, _ := item.(map[string]any)["write"].(bool)
			if selector == "" {
				return nil, errors.New("a selector is missing")
			}
			normal = append(normal, map[string]any{"selector": selector, "write": write})
		}
		slices.SortFunc(normal, func(a, b any) int {
			return strings.Compare(a.(map[string]any)["selector"].(string), b.(map[string]any)["selector"].(string))
		})
		if len(normal) > 0 {
			out[actor] = normal
		}
	}
	return out, nil
}

func normalRetention(value any) (any, error) {
	policies, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	for name, policy := range policies {
		if err := only(policy, retentionFields); err != nil || policy == nil || !ValidRepositoryName(name) {
			return nil, fmt.Errorf("%s: %w", name, cmp.Or(err, errors.New("a policy can be disabled, not deleted")))
		}
	}
	return policies, nil
}
