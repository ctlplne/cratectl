// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// migrationGrant is one cratectl repository grant translated from a named
// Nexus role. It is never broader than the role: read comes only from read
// or browse, and write only from add or edit, on exactly the mapped source
// repository.
type migrationGrant struct {
	Role   string `json:"role"`
	Actor  string `json:"actor"`
	Source string `json:"source"`
	Target string `json:"target"`
	Read   bool   `json:"read"`
	Write  bool   `json:"write"`
}

type nexusRole struct {
	ID         string   `json:"id"`
	Privileges []string `json:"privileges"`
	Roles      []string `json:"roles"`
}

type nexusPrivilege struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Format     string   `json:"format"`
	Repository string   `json:"repository"`
	Actions    []string `json:"actions"`
}

// translateRoles turns each operator-named role (ROLE -> ACTOR) into grants
// on the mapped repositories, following nested roles. Every privilege it
// does not translate is reported, so nothing is granted implicitly and
// nothing is silently dropped.
func translateRoles(ctx context.Context, n nexusSource, pairs [][2]string, roles map[string]string) ([]migrationGrant, []string, error) {
	grants, untranslated := []migrationGrant{}, []string{}
	if len(roles) == 0 {
		return grants, untranslated, nil
	}
	if n.kind != "nexus" {
		return nil, nil, errors.New("--grant translates Nexus Repository roles only")
	}
	raw, _, status, err := n.get(ctx, "/service/rest/v1/security/roles", 16<<20)
	var all []nexusRole
	if err != nil || status != 200 || json.Unmarshal(raw, &all) != nil {
		return nil, nil, fmt.Errorf("cannot read source roles (HTTP %d)", status)
	}
	raw, _, status, err = n.get(ctx, "/service/rest/v1/security/privileges", 64<<20)
	var privileges []nexusPrivilege
	if err != nil || status != 200 || json.Unmarshal(raw, &privileges) != nil {
		return nil, nil, fmt.Errorf("cannot read source privileges (HTTP %d)", status)
	}
	byRole, byPrivilege := map[string]nexusRole{}, map[string]nexusPrivilege{}
	for _, r := range all {
		byRole[r.ID] = r
	}
	for _, p := range privileges {
		byPrivilege[p.Name] = p
	}
	targets := map[string]string{}
	for _, pair := range pairs {
		targets[pair[0]] = pair[1]
	}
	names := make([]string, 0, len(roles))
	for role := range roles {
		names = append(names, role)
	}
	sort.Strings(names)
	for _, role := range names {
		actor := roles[role]
		if _, ok := byRole[role]; !ok {
			return nil, nil, fmt.Errorf("source role %s does not exist", role)
		}
		// The role and every role it nests, at most 16 deep.
		held, seen := map[string]bool{}, map[string]bool{}
		var walk func(id string, depth int) error
		walk = func(id string, depth int) error {
			if seen[id] {
				return nil
			}
			if depth > 16 {
				return fmt.Errorf("source role %s nests too deeply", role)
			}
			seen[id] = true
			r, ok := byRole[id]
			if !ok {
				untranslated = append(untranslated, role+": nested role "+id+" is not readable")
				return nil
			}
			for _, p := range r.Privileges {
				held[p] = true
			}
			for _, nested := range r.Roles {
				if err := walk(nested, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(role, 0); err != nil {
			return nil, nil, err
		}
		access := map[string]*migrationGrant{}
		heldNames := make([]string, 0, len(held))
		for p := range held {
			heldNames = append(heldNames, p)
		}
		sort.Strings(heldNames)
		for _, name := range heldNames {
			p, known := byPrivilege[name]
			target, mapped := targets[p.Repository]
			switch {
			case !known:
				untranslated = append(untranslated, role+": privilege "+name+" is not readable")
				continue
			case p.Type != "repository-view":
				untranslated = append(untranslated, role+": "+name+" ("+p.Type+") has no repository grant equivalent")
				continue
			case p.Repository == "*" || p.Repository == "":
				untranslated = append(untranslated, role+": "+name+" covers every repository, broader than the mapping")
				continue
			case !mapped:
				untranslated = append(untranslated, role+": "+name+" names unmapped repository "+p.Repository)
				continue
			}
			g := access[target]
			if g == nil {
				g = &migrationGrant{Role: role, Actor: actor, Source: p.Repository, Target: target}
				access[target] = g
			}
			for _, action := range p.Actions {
				switch strings.ToLower(action) {
				case "read", "browse":
					g.Read = true
				case "add", "edit":
					g.Write = true
				case "*":
					g.Read, g.Write = true, true
					untranslated = append(untranslated, role+": "+name+" also allows delete, which cratectl leaves to administrators")
				default:
					untranslated = append(untranslated, role+": "+name+" allows "+strings.ToLower(action)+", which cratectl leaves to administrators")
				}
			}
		}
		keys := make([]string, 0, len(access))
		for target := range access {
			keys = append(keys, target)
		}
		sort.Strings(keys)
		for _, target := range keys {
			g := access[target]
			if g.Write && !g.Read {
				// cratectl write authority includes read; a source role that
				// may add but not read is reported, not widened.
				untranslated = append(untranslated, role+": write on "+g.Source+" without read is not granted")
				continue
			}
			if g.Read {
				grants = append(grants, *g)
			}
		}
	}
	return grants, untranslated, nil
}

// applyGrants sets each translated grant on its cratectl repository, with an
// idempotency key per grant, so a repeated sync changes nothing.
func applyGrants(ctx context.Context, target agentClient, grants []migrationGrant) (int, error) {
	for _, g := range grants {
		body, _ := json.Marshal(map[string]any{"actor": g.Actor, "read": g.Read, "write": g.Write})
		key := "migrate-grant-" + crypt.Digest(body)[:24] + "-" + crypt.Digest([]byte(g.Target))[:12]
		raw, status, err := target.doKeyed(ctx, "PUT", "/api/v1/repositories/"+url.PathEscape(g.Target)+"/grants", body, key)
		if err != nil || status != 200 {
			return 0, fmt.Errorf("grant %s on %s: HTTP %d %s", g.Actor, g.Target, status, strings.TrimSpace(string(raw)))
		}
	}
	return len(grants), nil
}
