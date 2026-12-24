// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"path"
	"strings"

	"github.com/jackc/pgx/v5"
)

// mergedNameFormats are the formats whose groups can take versions of one
// name from several members. In the others the first member that has a name,
// or the hosted one, answers for all of it.
var mergedNameFormats = map[string]bool{"npm": true, "pypi": true, "maven": true, "go": true, "oci": true}

// hostedName is the package that a native name or Maven directory belongs to.
func hostedName(format, name string) string {
	if format == "maven" && strings.HasSuffix(name, "-SNAPSHOT") {
		return path.Dir(name)
	}
	return name
}

// hostedNameOfPath is the package that a raw path belongs to, or "" if it
// names none.
func hostedNameOfPath(format, p string) string {
	switch format {
	case "npm":
		if name, _, ok := strings.Cut(p, "/-/"); ok {
			return name
		}
	case "go":
		if name, _, ok := strings.Cut(p, "/@"); ok {
			return name
		}
	case "maven":
		p, _ = SplitMavenChecksumPath(p)
		if dir := path.Dir(p); path.Base(p) == "maven-metadata.xml" {
			return hostedName(format, dir)
		} else if name := path.Dir(dir); name != "." {
			return name
		}
	}
	return ""
}

// hostedNameHeld finds a stored version of the name $2 in the repositories $1.
var hostedNameHeld = map[string]string{
	"npm":  `starts_with(a.path,$2||'/-/')`,
	"pypi": `a.metadata->>'name'=$2`,
	"go":   `starts_with(a.path,$2||'/@v/')`,
	"oci":  `starts_with(a.path,$2||'/manifests/')`,
	// ARTIFACT/VERSION/ARTIFACT-..., so a group of artifacts is no name.
	"maven": `starts_with(a.path,$2||'/') AND split_part(substr(a.path,length($2)+2),'/',3)='' AND starts_with(split_part(substr(a.path,length($2)+2),'/',2),regexp_replace($2,'^.*/','')||'-')`,
}

// withoutProxiesOfHostedName leaves only the hosted members if the group
// protects hosted names and one of them has published name. Versions that were
// retired, denied or purged still hold it: their absence must not let somebody
// else's package take the name.
func withoutProxiesOfHostedName(ctx context.Context, tx pgx.Tx, group Repository, members []Repository, name string) ([]Repository, error) {
	if group.Mode != "group" || !group.Settings.ProtectHostedNames || name == "" {
		return members, nil
	}
	hosted, names := []Repository{}, []string{}
	for _, m := range members {
		if m.Mode == "hosted" {
			hosted, names = append(hosted, m), append(names, m.Name)
		}
	}
	if len(hosted) == 0 || len(hosted) == len(members) {
		return members, nil
	}
	condition, ok := hostedNameHeld[group.Format]
	if !ok {
		return nil, ErrConflict
	}
	var held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.repository=ANY($1::text[]) AND `+condition+`)`, names, name).Scan(&held); err != nil {
		return nil, err
	}
	if held {
		return hosted, nil
	}
	return members, nil
}

// GroupPathMembers lists the members that a group asks for a raw path, in
// order, after its namespace owners and its protection of hosted names. The
// caller must be able to read each of them.
func (s *Store) GroupPathMembers(ctx context.Context, i Identity, repo, p string) ([]string, error) {
	var out []string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if group.Mode != "group" {
			return ErrConflict
		}
		out, err = groupPathMembers(ctx, tx, i, group, p)
		return err
	})
	return out, err
}

func groupPathMembers(ctx context.Context, tx pgx.Tx, i Identity, group Repository, p string) ([]string, error) {
	members := MembersForPath(group, p)
	name := hostedNameOfPath(group.Format, p)
	if !group.Settings.ProtectHostedNames || name == "" {
		return members, nil
	}
	sources := make([]Repository, 0, len(members))
	for _, member := range members {
		source, err := repositoryInTx(ctx, tx, i, member, "read")
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	sources, err := withoutProxiesOfHostedName(ctx, tx, group, sources, name)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(sources))
	for _, source := range sources {
		out = append(out, source.Name)
	}
	return out, nil
}
