// SPDX-License-Identifier: BUSL-1.1
package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// maxAnswerBytes bounds one answer of the API.
const maxAnswerBytes = 16 << 20

// Configuration reads and changes how a tenant is configured, as a manifest says.
type Configuration struct {
	client           *http.Client
	authority, token string
	closeClient      func()
}

// OpenConfiguration uses an administrator's private client configuration.
func OpenConfiguration(path string) (*Configuration, error) {
	client, authority, token, closeClient, err := OpenClient(path)
	if err != nil {
		return nil, err
	}
	return &Configuration{client, authority, token, closeClient}, nil
}

func (c *Configuration) Close()            { c.closeClient() }
func (c *Configuration) Authority() string { return c.authority }

// Refusal is an answer of the API that is not a success.
type Refusal struct {
	Status       int
	Code, Action string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("the server answered %d %s: %s", r.Status, r.Code, r.Action)
}

func refusedWith(err error, status int) bool {
	var r *Refusal
	return errors.As(err, &r) && r.Status == status
}

// Change is one difference between a tenant and its manifest. Path is the place in
// the manifest. Null stands for something that does not exist.
type Change struct {
	Path   string `json:"path"`
	Before any    `json:"before"`
	After  any    `json:"after"`

	read  func(context.Context) (any, error)
	write func(ctx context.Context, w *writer) error
}

// Plan is what has to change. Its approval covers exactly these changes from
// exactly this state. Unlisted things are not in the manifest and stay.
type Plan struct {
	Version        int      `json:"version"`
	Authority      string   `json:"authority"`
	Tenant         string   `json:"tenant"`
	Changes        []Change `json:"changes"`
	Conflicts      []string `json:"conflicts"`
	Unlisted       []string `json:"unlisted"`
	ApprovalSHA256 string   `json:"approval_sha256,omitempty"`
}

// call sends one request. A change that has a key is sent again when the answer
// is lost, since the server makes it once.
func (c *Configuration) call(ctx context.Context, method, path string, header map[string]string, body, result any) error {
	raw := []byte(nil)
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for attempt := 1; ; attempt++ {
		answer, status, err := c.send(ctx, method, path, header, raw)
		if (err != nil || status == 429 || status >= 500 && status != 507) && attempt < 5 && ctx.Err() == nil {
			select {
			case <-time.After(time.Duration(attempt) * time.Second):
			case <-ctx.Done():
			}
			continue
		}
		if err != nil {
			return errors.New("the server gave no answer; check the address, its certificate and the network")
		}
		if status/100 != 2 {
			var refusal struct{ Error struct{ Code, Action string } }
			_ = json.Unmarshal(answer, &refusal)
			return &Refusal{status, refusal.Error.Code, refusal.Error.Action}
		}
		if result == nil {
			return nil
		}
		decoder := json.NewDecoder(bytes.NewReader(answer))
		decoder.UseNumber()
		if decoder.Decode(result) != nil {
			return errors.New("the server's answer is not the expected JSON")
		}
		return nil
	}
}

func (c *Configuration) send(ctx context.Context, method, path string, header map[string]string, body []byte) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, method, c.authority+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	for key, value := range header {
		request.Header.Set(key, value)
	}
	response, err := c.client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err == nil && len(answer) > maxAnswerBytes {
		err = errors.New("an answer of more than 16 MiB")
	}
	return answer, response.StatusCode, err
}

func (c *Configuration) get(ctx context.Context, path string, result any) error {
	return c.call(ctx, http.MethodGet, path, nil, nil, result)
}

// pages reads every page of a list.
func (c *Configuration) pages(ctx context.Context, path, query string) ([]map[string]any, error) {
	out, cursor := []map[string]any{}, ""
	for {
		values, _ := url.ParseQuery(query)
		if cursor != "" {
			values.Set("cursor", cursor)
		}
		var page struct {
			Items []map[string]any
			Next  string
		}
		if err := c.get(ctx, path+"?"+values.Encode(), &page); err != nil {
			return nil, err
		}
		if out = append(out, page.Items...); page.Next == "" {
			return out, nil
		}
		if page.Next == cursor {
			return nil, errors.New("a list does not end")
		}
		cursor = page.Next
	}
}

// writer makes the changes of one part. since is the journal entry up to which
// the part has been read.
type writer struct {
	*Configuration
	since       int64
	key, reason string
	number      int
}

func (w *writer) header() map[string]string {
	w.number++
	return map[string]string{"Idempotency-Key": w.key + "-" + strconv.Itoa(w.number), "Cratectl-Unchanged-Since": strconv.FormatInt(w.since, 10)}
}

func (w *writer) put(ctx context.Context, path string, body any) error {
	return w.call(ctx, http.MethodPut, path, w.header(), body, nil)
}

// Authorize checks that the credential is an administrator's of the tenant.
func (c *Configuration) Authorize(ctx context.Context, tenant string) error {
	var session struct{ Tenant, Role string }
	if err := c.get(ctx, "/api/v1/session", &session); err != nil {
		return err
	}
	if session.Tenant != tenant || session.Role != "admin" {
		return fmt.Errorf("the credential is not an administrator's of the tenant %s", tenant)
	}
	return nil
}

func (c *Configuration) checkpoint(ctx context.Context) (int64, error) {
	var head struct{ Checkpoint crypt.JournalAnchor }
	err := c.get(ctx, "/api/v1/audit/checkpoint", &head)
	return head.Checkpoint.Sequence, err
}

// observed is a repository as the API shows it.
type observed struct {
	Format   string         `json:"format"`
	Mode     string         `json:"mode"`
	Access   string         `json:"access"`
	Review   bool           `json:"require_review"`
	Revision int64          `json:"source_revision"`
	Settings map[string]any `json:"settings"`
	state    string
}

func (o *observed) fields() map[string]any {
	return map[string]any{"format": o.Format, "mode": o.Mode, "access": o.Access}
}

func repositoryPath(name string) string { return "/api/v1/repositories/" + name }

// repository returns nil if there is none.
func (c *Configuration) repository(ctx context.Context, name string) (*observed, error) {
	var o observed
	if err := c.get(ctx, repositoryPath(name)+"/configuration", &o); refusedWith(err, http.StatusNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var lifecycle struct{ State string }
	err := c.get(ctx, repositoryPath(name)+"/state", &lifecycle)
	o.state = lifecycle.State
	return &o, err
}

// repositoryPart is something of a repository that is read and replaced as a
// whole. after is nil or in the form that normal returns.
type repositoryPart struct {
	name   string
	normal func(any) (any, error)
	read   func(ctx context.Context, c *Configuration, name string) (any, error)
	write  func(ctx context.Context, w *writer, name string, before, after any) error
}

// ownSetting is a part that the API shows among the settings.
func ownSetting(key, address string, normal func(any) (any, error), body func(any) any) repositoryPart {
	return repositoryPart{key, normal, func(ctx context.Context, c *Configuration, name string) (any, error) {
		o, err := c.repository(ctx, name)
		if err != nil || o == nil {
			return nil, err
		}
		return o.Settings[key], nil
	}, func(ctx context.Context, w *writer, name string, _, after any) error {
		return w.put(ctx, repositoryPath(name)+"/"+address, body(after))
	}}
}

func policyBody(after any) any { return map[string]any{"policy": after} }

func quotaBody(after any) any {
	if after == nil {
		return map[string]any{}
	}
	return after
}

var repositoryParts []repositoryPart

func init() {
	repositoryParts = []repositoryPart{
		{"settings", normalSettings, func(ctx context.Context, c *Configuration, name string) (any, error) {
			o, err := c.repository(ctx, name)
			if err != nil || o == nil {
				return nil, err
			}
			return withoutOwn(o.Settings), nil
		}, writeSettings},
		{"labels", normalLabels, func(ctx context.Context, c *Configuration, name string) (any, error) {
			var answer struct{ Labels map[string]any }
			err := c.get(ctx, repositoryPath(name)+"/labels", &answer)
			return answer.Labels, err
		}, func(ctx context.Context, w *writer, name string, _, after any) error {
			return w.put(ctx, repositoryPath(name)+"/labels", map[string]any{"labels": after})
		}},
		{"owners", normalOwners, func(ctx context.Context, c *Configuration, name string) (any, error) {
			var answer struct{ Owners, Teams []any }
			if err := c.get(ctx, repositoryPath(name)+"/owners", &answer); err != nil {
				return nil, err
			}
			return normalOwners(map[string]any{"actors": answer.Owners, "teams": answer.Teams})
		}, func(ctx context.Context, w *writer, name string, _, after any) error {
			owners := after.(map[string]any)
			return w.put(ctx, repositoryPath(name)+"/owners", map[string]any{"owners": owners["actors"], "teams": owners["teams"]})
		}},
		{"grants", normalGrants, func(ctx context.Context, c *Configuration, name string) (any, error) {
			items, err := c.pages(ctx, repositoryPath(name)+"/grants", "limit=1000")
			if err != nil {
				return nil, err
			}
			return normalGrants(anyList(items))
		}, writeGrants},
		{"selectors", normalSelectors, func(ctx context.Context, c *Configuration, name string) (any, error) {
			items, err := c.pages(ctx, repositoryPath(name)+"/selectors", "limit=1000")
			if err != nil {
				return nil, err
			}
			actors := map[string]any{}
			for _, item := range items {
				actor, _ := item["actor"].(string)
				list, _ := actors[actor].([]any)
				actors[actor] = append(list, map[string]any{"selector": item["selector"], "write": item["write"]})
			}
			return normalSelectors(actors)
		}, writeSelectors},
		ownSetting("quota", "quota", asIs("max_bytes", "max_artifacts"), quotaBody),
		ownSetting("signature_policy", "signature-policy", asIs(), policyBody),
		ownSetting("vulnerability_policy", "vulnerability-policy", asIs(), policyBody),
		{"retention_policies", normalRetention, func(ctx context.Context, c *Configuration, name string) (any, error) {
			policies, err := c.retention(ctx, name)
			out := map[string]any{}
			for policy, item := range policies {
				out[policy] = picked(item, retentionFields)
			}
			return out, err
		}, writeRetention},
		{"purge_schedule", asIs(append([]string{"authorize_future_purges"}, purgeFields...)...), func(ctx context.Context, c *Configuration, name string) (any, error) {
			schedule, err := c.purgeSchedule(ctx, name)
			return picked(schedule, purgeFields), err
		}, func(ctx context.Context, w *writer, name string, _, after any) error {
			schedule, err := w.purgeSchedule(ctx, name)
			if err != nil {
				return err
			}
			body := map[string]any{"expected_revision": json.Number("0"), "reason": w.reason, "enabled": false, "authorize_future_purges": false}
			if revision, ok := schedule["revision"]; ok {
				body["expected_revision"] = revision
			}
			maps.Copy(body, after.(map[string]any))
			return w.put(ctx, repositoryPath(name)+"/purge-schedule", body)
		}},
	}
}

func anyList(items []map[string]any) []any {
	out := make([]any, len(items))
	for n, item := range items {
		out[n] = item
	}
	return out
}

func withoutOwn(settings map[string]any) map[string]any {
	out := maps.Clone(settings)
	for _, key := range ownSettings {
		delete(out, key)
	}
	return out
}

// writeSettings replaces the settings at the revision that was read, and sends the
// quota and the policies along, which the same request would otherwise remove.
func writeSettings(ctx context.Context, w *writer, name string, _, after any) error {
	o, err := w.repository(ctx, name)
	if err != nil {
		return err
	}
	if o == nil {
		return errors.New("there is no such repository")
	}
	return w.put(ctx, repositoryPath(name)+"/configuration", settingsRequest(o, after, w.reason, false))
}

func settingsRequest(o *observed, after any, reason string, try bool) map[string]any {
	settings := maps.Clone(after.(map[string]any))
	for _, key := range ownSettings {
		if value, ok := o.Settings[key]; ok {
			settings[key] = value
		}
	}
	request := map[string]any{"expected_revision": o.Revision, "settings": settings, "reason": reason}
	if try {
		request["dry_run"] = true
	}
	return request
}

func writeGrants(ctx context.Context, w *writer, name string, before, after any) error {
	current := map[string]any{}
	for _, grant := range before.([]any) {
		current[subject(grant.(map[string]any))] = grant
	}
	path := repositoryPath(name) + "/grants"
	// Access is taken away before it is given.
	wanted := map[string]bool{}
	for _, grant := range after.([]any) {
		wanted[subject(grant.(map[string]any))] = true
	}
	for _, key := range slices.Sorted(maps.Keys(current)) {
		if !wanted[key] {
			gone := maps.Clone(current[key].(map[string]any))
			gone["read"], gone["write"] = false, false
			if err := w.put(ctx, path, gone); err != nil {
				return err
			}
		}
	}
	for _, grant := range after.([]any) {
		if !same(current[subject(grant.(map[string]any))], grant) {
			if err := w.put(ctx, path, grant); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeSelectors(ctx context.Context, w *writer, name string, before, after any) error {
	old, wanted := before.(map[string]any), after.(map[string]any)
	actors := maps.Clone(old)
	maps.Copy(actors, wanted)
	for _, actor := range slices.Sorted(maps.Keys(actors)) {
		if same(old[actor], wanted[actor]) {
			continue
		}
		list := wanted[actor]
		if list == nil {
			list = []any{}
		}
		if err := w.put(ctx, repositoryPath(name)+"/selectors", map[string]any{"actor": actor, "selectors": list}); err != nil {
			return err
		}
	}
	return nil
}

func (c *Configuration) retention(ctx context.Context, name string) (map[string]map[string]any, error) {
	out, after := map[string]map[string]any{}, ""
	for {
		var page struct {
			Items []map[string]any
			More  bool
		}
		if err := c.get(ctx, repositoryPath(name)+"/retention-policies?limit=100&after="+url.QueryEscape(after), &page); err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			after, _ = item["name"].(string)
			out[after] = item
		}
		if !page.More || len(page.Items) == 0 {
			return out, nil
		}
	}
}

func writeRetention(ctx context.Context, w *writer, name string, before, after any) error {
	current, err := w.retention(ctx, name)
	if err != nil {
		return err
	}
	for _, policy := range slices.Sorted(maps.Keys(after.(map[string]any))) {
		wanted := after.(map[string]any)[policy].(map[string]any)
		if same(before.(map[string]any)[policy], wanted) {
			continue
		}
		body := map[string]any{"expected_revision": json.Number("0"), "keep_last": 0, "protect_tagged": false, "enabled": false, "reason": w.reason}
		if revision, ok := current[policy]["revision"]; ok {
			body["expected_revision"] = revision
		}
		maps.Copy(body, wanted)
		if err := w.put(ctx, repositoryPath(name)+"/retention-policies/"+policy, body); err != nil {
			return err
		}
	}
	return nil
}

func (c *Configuration) purgeSchedule(ctx context.Context, name string) (map[string]any, error) {
	var schedule map[string]any
	err := c.get(ctx, repositoryPath(name)+"/purge-schedule", &schedule)
	if refusedWith(err, http.StatusNotFound) {
		return nil, nil
	}
	return schedule, err
}

// items reads a section, by name.
func (c *Configuration) items(ctx context.Context, s section) (map[string]map[string]any, error) {
	var answer struct{ Items []map[string]any }
	if err := c.get(ctx, s.path, &answer); err != nil {
		return nil, err
	}
	out := map[string]map[string]any{}
	for _, item := range answer.Items {
		name, _ := item[s.key].(string)
		out[name] = item
	}
	return out, nil
}

// filled adds what the server adds to a template that leaves it out.
func filled(s section, item any) any {
	object, ok := item.(map[string]any)
	definition, inner := object["definition"].(map[string]any)
	if s.name != "templates" || !ok || !inner {
		return item
	}
	definition = maps.Clone(definition)
	for key, value := range map[string]string{"mode": "hosted", "access": "tenant"} {
		if empty(definition[key]) {
			definition[key] = value
		}
	}
	object = maps.Clone(object)
	object["definition"] = definition
	return object
}

// Plan compares the tenant with the manifest and changes nothing.
func (c *Configuration) Plan(ctx context.Context, m *Manifest) (*Plan, error) {
	if err := c.Authorize(ctx, m.Tenant); err != nil {
		return nil, err
	}
	plan := &Plan{Version: ManifestVersion, Authority: c.authority, Tenant: m.Tenant, Changes: []Change{}, Conflicts: []string{}, Unlisted: []string{}}
	if err := c.planRepositories(ctx, m, plan); err != nil {
		return nil, err
	}
	for _, s := range sections {
		wanted, named := m.Sections[s.name]
		if !named {
			continue
		}
		current, err := c.items(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		for _, name := range slices.Sorted(maps.Keys(current)) {
			if _, ok := wanted[name]; !ok {
				plan.Unlisted = append(plan.Unlisted, s.name+"/"+name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(wanted)) {
			after := filled(s, wanted[name])
			read := func(ctx context.Context) (any, error) {
				items, err := c.items(ctx, s)
				if err != nil || items[name] == nil {
					return nil, err
				}
				return picked(items[name], s.fields), nil
			}
			var before any
			if current[name] != nil {
				before = picked(current[name], s.fields)
			}
			if same(before, after) {
				continue
			}
			plan.Changes = append(plan.Changes, Change{Path: s.name + "/" + name, Before: before, After: after, read: read, write: func(ctx context.Context, w *writer) error {
				if after == nil {
					return w.call(ctx, http.MethodDelete, s.path+"/"+name, w.header(), nil, nil)
				}
				return w.put(ctx, s.path+"/"+name, after)
			}})
		}
	}
	for _, d := range documents {
		after, named := m.Documents[d.name]
		if !named {
			continue
		}
		read := func(ctx context.Context) (any, error) {
			var current map[string]any
			err := c.get(ctx, d.path, &current)
			if refusedWith(err, http.StatusNotFound) {
				return nil, nil
			}
			return picked(current, d.fields), err
		}
		before, err := read(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
		if !same(before, after) {
			plan.Changes = append(plan.Changes, Change{Path: d.name, Before: before, After: after, read: read, write: func(ctx context.Context, w *writer) error { return w.put(ctx, d.path, after) }})
		}
	}
	if len(plan.Changes) > 0 && len(plan.Conflicts) == 0 {
		raw, err := json.Marshal([]any{plan.Version, plan.Authority, plan.Tenant, plan.Changes})
		if err != nil {
			return nil, err
		}
		plan.ApprovalSHA256 = crypt.Digest(raw)
	}
	return plan, nil
}

func (c *Configuration) planRepositories(ctx context.Context, m *Manifest, plan *Plan) error {
	if len(m.Repositories) == 0 {
		return nil
	}
	listed, err := c.pages(ctx, "/api/v1/repositories", "limit=1000")
	if err != nil {
		return err
	}
	for _, item := range listed {
		name, _ := item["name"].(string)
		if _, ok := m.Repositories[name]; !ok {
			plan.Unlisted = append(plan.Unlisted, "repositories/"+name)
		}
	}
	slices.Sort(plan.Unlisted)
	// Groups come last, because their members have to exist.
	order := slices.Sorted(maps.Keys(m.Repositories))
	slices.SortStableFunc(order, func(a, b string) int {
		rank := map[any]int{"proxy": 1, "group": 2}
		return rank[m.Repositories[a]["mode"]] - rank[m.Repositories[b]["mode"]]
	})
	for _, name := range order {
		if err := c.planRepository(ctx, name, m.Repositories[name], plan); err != nil {
			return fmt.Errorf("repositories/%s: %w", name, err)
		}
	}
	return nil
}

func (c *Configuration) planRepository(ctx context.Context, name string, wanted map[string]any, plan *Plan) error {
	current, err := c.repository(ctx, name)
	if err != nil {
		return err
	}
	at := "repositories/" + name
	exists := func(ctx context.Context) (any, error) {
		now, err := c.repository(ctx, name)
		if err != nil || now == nil {
			return nil, err
		}
		return now.fields(), nil
	}
	fresh := current == nil
	if fresh {
		after := map[string]any{"format": wanted["format"], "mode": wanted["mode"], "access": wanted["access"], "require_review": wanted["require_review"] == true}
		if settings, ok := wanted["settings"]; ok {
			after["settings"] = settings
		}
		plan.Changes = append(plan.Changes, Change{Path: at, After: after, read: exists, write: func(ctx context.Context, w *writer) error {
			body := maps.Clone(after)
			body["name"] = name
			return w.call(ctx, http.MethodPost, "/api/v1/repositories", w.header(), body, nil)
		}})
	} else {
		now := current.fields()
		for _, key := range identity {
			if now[key] != wanted[key] {
				plan.Conflicts = append(plan.Conflicts, fmt.Sprintf("%s: %s is %v and cannot become %v", at, key, now[key], wanted[key]))
			}
		}
		if current.state != "active" {
			plan.Conflicts = append(plan.Conflicts, fmt.Sprintf("%s: it is %s", at, current.state))
			return nil
		}
		if review, named := wanted["require_review"]; named && review != current.Review {
			plan.Changes = append(plan.Changes, Change{Path: at + "/require_review", Before: current.Review, After: review, read: func(ctx context.Context) (any, error) {
				now, err := c.repository(ctx, name)
				if err != nil || now == nil {
					return nil, err
				}
				return now.Review, nil
			}, write: func(ctx context.Context, w *writer) error {
				return w.put(ctx, repositoryPath(name)+"/policy", map[string]any{"require_review": review})
			}})
		}
	}
	for _, part := range repositoryParts {
		after, named := wanted[part.name]
		if !named || fresh && part.name == "settings" {
			continue
		}
		read := func(ctx context.Context) (any, error) { return part.read(ctx, c, name) }
		var before any
		if fresh {
			// What a repository has that was just made.
			if before, err = part.normal(map[string]any{}); err != nil {
				before, err = part.normal([]any{})
			}
		} else if before, err = read(ctx); err == nil && part.name == "settings" {
			after, err = c.effective(ctx, name, current, before, after)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", part.name, err)
		}
		if part.name == "retention_policies" {
			if policies, ok := before.(map[string]any); ok {
				for _, policy := range slices.Sorted(maps.Keys(policies)) {
					if _, listed := after.(map[string]any)[policy]; !listed {
						plan.Unlisted = append(plan.Unlisted, at+"/retention_policies/"+policy)
						policies = maps.Clone(policies)
						delete(policies, policy)
					}
				}
				before = policies
			}
		}
		if same(before, shown(part.name, after)) {
			continue
		}
		plan.Changes = append(plan.Changes, Change{Path: at + "/" + part.name, Before: before, After: after, read: read, write: func(ctx context.Context, w *writer) error {
			return part.write(ctx, w, name, before, after)
		}})
	}
	return nil
}

// shown leaves out a consent that the API does not show again.
func shown(part string, after any) any {
	if part != "purge_schedule" {
		return after
	}
	return picked(after, purgeFields)
}

// effective returns the settings as the server would keep them, so that what it
// adds does not look like a difference. A setting that names a repository of the
// same manifest that does not exist yet stays as it is.
func (c *Configuration) effective(ctx context.Context, name string, current *observed, before, after any) (any, error) {
	if same(before, after) {
		return after, nil
	}
	var preview struct{ Settings map[string]any }
	err := c.call(ctx, http.MethodPut, repositoryPath(name)+"/configuration", nil, settingsRequest(current, after, "Compare with a manifest", true), &preview)
	if refusedWith(err, http.StatusNotFound) {
		return after, nil
	}
	return withoutOwn(preview.Settings), err
}

// Read describes the tenant as a manifest that it already matches. Repositories
// that are not active cannot be managed by one; their names and states come apart.
func (c *Configuration) Read(ctx context.Context, tenant string) (map[string]any, []string, error) {
	if err := c.Authorize(ctx, tenant); err != nil {
		return nil, nil, err
	}
	out, inactive := map[string]any{"version": ManifestVersion, "tenant": tenant}, []string{}
	listed, err := c.pages(ctx, "/api/v1/repositories", "limit=1000")
	if err != nil {
		return nil, nil, err
	}
	repositories := map[string]any{}
	for _, item := range listed {
		name, _ := item["name"].(string)
		o, err := c.repository(ctx, name)
		if err != nil || o == nil {
			return nil, nil, fmt.Errorf("repositories/%s: %w", name, errors.Join(err, errors.New("it could not be read")))
		}
		if o.state != "active" {
			inactive = append(inactive, name+" is "+o.state)
			continue
		}
		repository := o.fields()
		repository["require_review"] = o.Review
		for _, part := range repositoryParts {
			value, err := part.read(ctx, c, name)
			if err != nil {
				// Some formats have no retention, purge or paged grants.
				var refusal *Refusal
				if errors.As(err, &refusal) && refusal.Status < 500 && (part.name == "retention_policies" || part.name == "purge_schedule") {
					continue
				}
				return nil, nil, fmt.Errorf("repositories/%s/%s: %w", name, part.name, err)
			}
			if part.name == "purge_schedule" && value != nil && value.(map[string]any)["enabled"] == true {
				value.(map[string]any)["authorize_future_purges"] = true
			}
			if !empty(value) {
				repository[part.name] = value
			}
		}
		repositories[name] = repository
	}
	out["repositories"] = repositories
	for _, s := range sections {
		current, err := c.items(ctx, s)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", s.name, err)
		}
		items := map[string]any{}
		for name, item := range current {
			items[name] = picked(item, s.fields)
		}
		if len(items) > 0 {
			out[s.name] = items
		}
	}
	for _, d := range documents {
		var current map[string]any
		if err := c.get(ctx, d.path, &current); refusedWith(err, http.StatusNotFound) {
			continue
		} else if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", d.name, err)
		}
		if value := picked(current, d.fields); value != nil {
			out[d.name] = value
		}
	}
	return out, inactive, nil
}

// ErrUnapproved refuses to apply another plan than the one that was approved.
var ErrUnapproved = errors.New("this is not the approved plan; look at the current one and approve it")

// Apply makes the changes of the plan with this approval, one after another. Each
// is made only if its part of the tenant is still as the plan shows it. It returns
// the plan, and stops at the first change that cannot be made.
func (c *Configuration) Apply(ctx context.Context, m *Manifest, approval, reason string) (*Plan, error) {
	plan, err := c.Plan(ctx, m)
	if err != nil {
		return nil, err
	}
	if len(plan.Conflicts) > 0 {
		return plan, errors.New("the manifest cannot be applied: " + strings.Join(plan.Conflicts, "; "))
	}
	if len(plan.Changes) == 0 {
		return plan, nil
	}
	if plan.ApprovalSHA256 != approval {
		return plan, ErrUnapproved
	}
	for n, change := range plan.Changes {
		if err := c.change(ctx, change, "manifest-"+approval[:32]+"-"+strconv.Itoa(n), reason); err != nil {
			return plan, fmt.Errorf("%d of %d changes were made; %s: %w", n, len(plan.Changes), change.Path, err)
		}
	}
	return plan, nil
}

func (c *Configuration) change(ctx context.Context, change Change, key, reason string) error {
	since, err := c.checkpoint(ctx)
	if err != nil {
		return err
	}
	now, err := change.read(ctx)
	if err != nil {
		return err
	}
	before := change.Before
	if _, policies := now.(map[string]any); policies && strings.HasSuffix(change.Path, "/retention_policies") {
		// Policies that the manifest does not list are not part of the change.
		listed := map[string]any{}
		for name := range change.After.(map[string]any) {
			listed[name] = now.(map[string]any)[name]
		}
		now = listed
	}
	if !same(now, before) {
		return errors.New("it has changed since the plan")
	}
	return change.write(ctx, &writer{Configuration: c, since: since, key: key, reason: reason})
}
