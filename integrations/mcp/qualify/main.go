// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type profile struct {
	phase, executable, config, authority, tenant, repository, artifact, digest, manifest, approval string
}

type result struct {
	Phase    string   `json:"phase"`
	Protocol string   `json:"protocol"`
	Checks   []string `json:"checks"`
}

type observation struct {
	Source struct {
		Registry string `json:"registry"`
		Tenant   string `json:"tenant"`
	} `json:"source"`
	Page struct {
		Items []struct {
			Name     string `json:"name"`
			Digest   string `json:"digest"`
			Decision string `json:"decision"`
		} `json:"items"`
		Next string `json:"next"`
	} `json:"page"`
	Record struct {
		Name          string   `json:"name"`
		Role          string   `json:"role"`
		Formats       []string `json:"formats"`
		Repository    string   `json:"repository"`
		Path          string   `json:"path"`
		Digest        string   `json:"digest"`
		Decision      string   `json:"decision"`
		RequireReview bool     `json:"require_review"`
		Revision      *int64   `json:"revision"`
		Held          *bool    `json:"held"`
		Deleted       *bool    `json:"deleted"`
		Purged        *bool    `json:"purged"`
		Manifest      []struct {
			Digest string `json:"digest"`
		} `json:"manifest"`
		Entries []struct {
			Digest string `json:"digest"`
		} `json:"entries"`
		Artifacts []any `json:"artifacts"`
		Changes   []struct {
			Path string `json:"path"`
		} `json:"changes"`
		Approval string `json:"approval"`
		Applied  bool   `json:"applied"`
	} `json:"record"`
}

func qualify(ctx context.Context, p profile) (record result, err error) {
	arguments := []string{"--client-config", p.config, "--authority", p.authority, "--tenant", p.tenant, "--allow-metadata"}
	if p.phase == "admin-configured" {
		arguments = append(arguments, "--allow-changes")
	}
	command := exec.CommandContext(ctx, p.executable, arguments...)
	command.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "cratectl-qualification", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		return record, errors.New("the official MCP client could not connect to the candidate process")
	}
	defer func() { err = errors.Join(err, session.Close()) }()
	version := session.InitializeResult().ProtocolVersion
	if version != "2026-07-28" {
		return record, errors.New("expected the official MCP 2026-07-28 protocol")
	}
	record = result{Phase: p.phase, Protocol: version, Checks: []string{"native candidate stdio over MCP 2026-07-28"}}
	check := func(label string, condition bool) error {
		if !condition {
			return errors.New(label)
		}
		record.Checks = append(record.Checks, label)
		return nil
	}
	call := func(name string, args any) (observation, string, error) {
		var observed observation
		answer, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || answer == nil {
			return observed, "", fmt.Errorf("%s tool call did not complete", name)
		}
		if answer.IsError {
			for _, content := range answer.Content {
				if block, ok := content.(*mcp.TextContent); ok {
					return observed, block.Text, nil
				}
			}
			return observed, "", fmt.Errorf("%s tool returned an error without a decision", name)
		}
		raw, err := json.Marshal(answer.StructuredContent)
		if err != nil || len(raw) > 512<<10 || strings.Contains(string(raw), "private-lifecycle-marker") || json.Unmarshal(raw, &observed) != nil ||
			observed.Source.Registry != p.authority || observed.Source.Tenant != p.tenant {
			return observed, "", fmt.Errorf("%s tool returned an invalid evidence scope", name)
		}
		return observed, "", nil
	}
	repository := map[string]any{"repository": p.repository}
	reference := map[string]any{"repository": p.repository, "path": p.artifact}
	const lifecycle = "cratectl_get_artifact_lifecycle"
	coordinate := map[string]any{"repository": p.repository, "path": p.artifact, "digest": p.digest}
	expect := func(label, toolName string, args any, code string, match func(observation) bool) error {
		item, failure, err := call(toolName, args)
		if err != nil {
			return err
		}
		if code != "" {
			return check(label, strings.Contains(failure, code))
		}
		return check(label, failure == "" && match(item))
	}
	matchesReference := func(decision string) func(observation) bool {
		return func(v observation) bool {
			return v.Record.Repository == p.repository && v.Record.Path == p.artifact &&
				v.Record.Digest == p.digest && v.Record.Decision == decision
		}
	}
	checkLifecycle := func(label string, revision int64, held, deleted bool) error {
		return expect(label, lifecycle, coordinate, "", func(v observation) bool {
			r := v.Record
			return r.Repository == p.repository && r.Path == p.artifact && r.Digest == p.digest &&
				r.Revision != nil && *r.Revision == revision && r.Held != nil && *r.Held == held &&
				r.Deleted != nil && *r.Deleted == deleted && r.Purged != nil && !*r.Purged
		})
	}
	switch p.phase {
	case "admin-pending":
		inventory, err := session.ListTools(ctx, nil)
		if err != nil {
			return record, err
		}
		names := make([]string, 0, len(inventory.Tools))
		for _, tool := range inventory.Tools {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				return record, errors.New("found an unreviewed tool capability")
			}
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if err := check("exact inventory of twelve read-only tools",
			reflect.DeepEqual(names, []string{"cratectl_find_impact", "cratectl_get_artifact", lifecycle, "cratectl_get_build", "cratectl_get_release", "cratectl_get_repository", "cratectl_get_scan",
				"cratectl_list_artifacts", "cratectl_list_repositories", "cratectl_plan_configuration", "cratectl_search", "cratectl_session"})); err != nil {
			return record, err
		}
		if err := expect("admin session includes npm and git-lfs in the expanded registry format inventory",
			"cratectl_session", nil, "", func(v observation) bool {
				return v.Record.Role == "admin" && len(v.Record.Formats) > 16 &&
					slices.Contains(v.Record.Formats, "npm") && slices.Contains(v.Record.Formats, "git-lfs")
			}); err != nil {
			return record, err
		}
		first, msg, err := call("cratectl_list_repositories", map[string]any{"limit": 1, "search": "cratectl-"})
		if err != nil || msg != "" || len(first.Page.Items) != 1 || first.Page.Next == "" {
			return record, errors.New("the real registry did not return a bounded live continuation")
		}
		err = expect("authorized repository cursor returns the next distinct repository", "cratectl_list_repositories",
			map[string]any{"limit": 1, "search": "cratectl-", "cursor": first.Page.Next}, "",
			func(v observation) bool {
				return len(v.Page.Items) == 1 && v.Page.Items[0].Name != first.Page.Items[0].Name
			})
		if err != nil {
			return record, err
		}
		if err := checkLifecycle("initial unheld lifecycle revision matches the published digest", 0, false, false); err != nil {
			return record, err
		}
		mismatch := map[string]any{"repository": p.repository, "path": p.artifact, "digest": strings.Repeat("0", 64)}
		if err := expect("different digest cannot receive lifecycle evidence", lifecycle, mismatch, "registry_response", nil); err != nil {
			return record, err
		}
		return record, expect("administrator sees the exact unassessed artifact digest", "cratectl_get_artifact", reference, "", matchesReference("unassessed"))
	case "admin-evidence":
		if err := expect("search finds the exact artifact by a part of its digest", "cratectl_search", map[string]any{"query": strings.ToUpper(p.digest[:12])}, "", func(v observation) bool {
			return len(v.Page.Items) == 1 && v.Page.Items[0].Digest == p.digest
		}); err != nil {
			return record, err
		}
		if err := expect("a release names the exact digest that it carries", "cratectl_get_release", map[string]any{"name": "cratectl-release", "version": "1.0"}, "", func(v observation) bool {
			return len(v.Record.Manifest) == 1 && v.Record.Manifest[0].Digest == p.digest
		}); err != nil {
			return record, err
		}
		if err := expect("a build names the exact digest that it made", "cratectl_get_build", map[string]any{"name": "cratectl-build", "number": "7"}, "", func(v observation) bool {
			return len(v.Record.Entries) == 1 && v.Record.Entries[0].Digest == p.digest
		}); err != nil {
			return record, err
		}
		if err := expect("an artifact that was not scanned has no result", "cratectl_get_scan", reference, "registry_absent", nil); err != nil {
			return record, err
		}
		err = expect("a vulnerability that nothing reports has no impact", "cratectl_find_impact", map[string]any{"vulnerability": "CVE-2026-0001"}, "",
			func(v observation) bool { return v.Record.Artifacts != nil && len(v.Record.Artifacts) == 0 })
	case "admin-configured":
		inventory, err := session.ListTools(ctx, nil)
		if err != nil {
			return record, err
		}
		writing := []string{}
		for _, tool := range inventory.Tools {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				writing = append(writing, tool.Name)
			}
		}
		if err := check("with changes allowed exactly one of thirteen tools writes", len(inventory.Tools) == 13 && slices.Equal(writing, []string{"cratectl_apply_configuration"})); err != nil {
			return record, err
		}
		// The approval comes from the command line, as a person passes it on.
		manifest := map[string]any{"manifest": p.manifest}
		planned, failure, err := call("cratectl_plan_configuration", manifest)
		if err != nil {
			return record, err
		}
		if err := check("a plan names the one change and asks for a person's approval", failure == "" && len(planned.Record.Changes) == 1 && planned.Record.Changes[0].Path == "repositories/"+p.repository+"/labels" &&
			strings.HasPrefix(planned.Record.Approval, "A person reviews") && !strings.Contains(planned.Record.Approval, p.approval)); err != nil {
			return record, err
		}
		approved := map[string]any{"manifest": manifest["manifest"], "approval_sha256": strings.Repeat("0", 64)}
		if err := expect("another approval changes nothing", "cratectl_apply_configuration", approved, "not the approved plan", nil); err != nil {
			return record, err
		}
		approved["approval_sha256"] = p.approval
		if err := expect("the approved plan is applied", "cratectl_apply_configuration", approved, "", func(v observation) bool { return v.Record.Applied }); err != nil {
			return record, err
		}
		return record, expect("nothing is left to change", "cratectl_plan_configuration", manifest, "", func(v observation) bool { return len(v.Record.Changes) == 0 && v.Record.Approval == "" })
	case "reader-tools":
		if err := expect("a reader cannot plan the tenant's configuration", "cratectl_plan_configuration", map[string]any{"manifest": fmt.Sprintf(`{"version":2,"tenant":%q}`, p.tenant)}, "not an administrator", nil); err != nil {
			return record, err
		}
		err = expect("a reader's search keeps to its grants", "cratectl_search", map[string]any{"query": p.digest}, "", func(v observation) bool { return len(v.Page.Items) == 0 })
	case "admin-held":
		err = checkLifecycle("hold survives restart without disclosing its reason", 1, true, false)
	case "admin-deleted":
		err = checkLifecycle("released and deleted digest remains retained at revision three", 3, false, true)
	case "admin-restored":
		err = checkLifecycle("restored digest is active after restart at revision four", 4, false, false)
	case "reader-ungranted":
		err = expect("current repository grant denies the reader", "cratectl_get_repository", repository, "registry_denied", nil)
	case "reader-pending":
		err = expect("granted reader can inspect repository review settings", "cratectl_get_repository", repository, "",
			func(v observation) bool { return v.Record.Name == p.repository && v.Record.RequireReview })
		if err != nil {
			return record, err
		}
		err = expect("unassessed digest is withheld by current policy", "cratectl_get_artifact", reference, "registry_denied", nil)
		if err != nil {
			return record, err
		}
		err = expect("pending references stay outside the reader inventory", "cratectl_list_artifacts", repository, "",
			func(v observation) bool { return len(v.Page.Items) == 0 })
	case "reader-approved":
		if err := expect("read grant alone cannot inspect lifecycle after approval", lifecycle, coordinate, "registry_denied", nil); err != nil {
			return record, err
		}
		err = expect("approved artifact identity survives restart under the same reader grant", "cratectl_get_artifact", reference, "", matchesReference("allowed"))
	case "other-tenant":
		if err := expect("different tenant cannot inspect lifecycle", lifecycle, coordinate, "registry_scope", nil); err != nil {
			return record, err
		}
		err = expect("different live tenant credential is refused by the adapter", "cratectl_session", nil, "registry_scope", nil)
	case "revoked":
		if err := expect("revoked credential cannot inspect lifecycle", lifecycle, coordinate, "registry_unauthenticated", nil); err != nil {
			return record, err
		}
		err = expect("currently revoked credential cannot return registry metadata", "cratectl_session", nil, "registry_unauthenticated", nil)
	default:
		err = errors.New("unknown owned MCP verification phase")
	}
	return record, err
}

func main() {
	var p profile
	flag.StringVar(&p.phase, "phase", "", "owned verification phase")
	flag.StringVar(&p.executable, "server", "", "exact candidate stdio binary")
	flag.StringVar(&p.config, "config", "", "private fixture client configuration")
	flag.StringVar(&p.authority, "authority", "", "owned HTTPS registry")
	flag.StringVar(&p.tenant, "tenant", "", "expected fixture tenant")
	flag.StringVar(&p.repository, "repository", "", "owned repository")
	flag.StringVar(&p.artifact, "artifact-path", "", "exact fixture artifact path")
	flag.StringVar(&p.digest, "digest", "", "expected artifact SHA-256")
	flag.StringVar(&p.manifest, "manifest", "", "manifest of the tenant")
	flag.StringVar(&p.approval, "approval", "", "approval_sha256 of the manifest's reviewed plan")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	record, err := qualify(ctx, p)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(record)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
