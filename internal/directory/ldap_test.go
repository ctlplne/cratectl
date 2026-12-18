// SPDX-License-Identifier: BUSL-1.1
package directory

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func valid() Config {
	return Config{URL: "ldaps://directory.example.test", UserDNTemplate: "uid={user},ou=people,dc=acme,dc=test", GroupBaseDN: "ou=groups,dc=acme,dc=test",
		GroupFilter: "(&(objectClass=groupOfNames)(member={dn}))", RoleMappings: map[string]string{"cn=w,ou=groups,dc=acme,dc=test": "writer"}}
}

// Configurations need an encrypted or local connection, exactly one {user}
// and {dn}, a valid filter and known roles.
func TestConfigValidation(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"credentials in URL": func(c *Config) { c.URL = "ldaps://u:p@directory.example.test" },
		"unknown scheme":     func(c *Config) { c.URL = "http://directory.example.test" },
		"relative socket":    func(c *Config) { c.URL = "ldapi://relative/socket" },
		"no user":            func(c *Config) { c.UserDNTemplate = "uid=x,dc=acme" },
		"two users":          func(c *Config) { c.UserDNTemplate = "uid={user},cn={user}" },
		"no dn":              func(c *Config) { c.GroupFilter = "(objectClass=groupOfNames)" },
		"bad filter":         func(c *Config) { c.GroupFilter = "(&(member={dn})" },
		"unknown role":       func(c *Config) { c.RoleMappings = map[string]string{"cn=x": "owner"} },
		"no mappings":        func(c *Config) { c.RoleMappings = nil },
	} {
		c := valid()
		mutate(&c)
		if c.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
	if err := (Config{URL: "ldapi:///tmp/s", UserDNTemplate: "uid={user}", GroupBaseDN: "dc=x", GroupFilter: "(member={dn})", RoleMappings: map[string]string{"cn=x": "reader"}}).Validate(); err != nil {
		t.Fatal("ldapi socket", err)
	}
	// Active Directory resolves nesting itself with its in-chain matching rule.
	inChain := valid()
	inChain.GroupFilter = "(member:1.2.840.113556.1.4.1941:={dn})"
	if err := inChain.Validate(); err != nil {
		t.Fatal("in-chain filter", err)
	}
}

// Names that could alter a DN or filter never reach the directory.
func TestAuthenticateRefusesUnsafeNames(t *testing.T) {
	for _, user := range []string{"", "Alice", "a*", "a)(uid=*", "a,ou=x", "a\\"} {
		if _, err := Authenticate(context.Background(), valid(), user, "secret"); err != ErrInvalid {
			t.Fatal("contacted the directory for", user, err)
		}
	}
}

// fakeGroups is a directory of groupOfNames entries: each group's members.
// It answers the OR of templated filters memberGroups sends.
type fakeGroups struct {
	members  map[string][]string
	searches int
}

func (f *fakeGroups) search(filter string, limit int) ([]string, error) {
	f.searches++
	var found []string
	for group, members := range f.members {
		for _, member := range members {
			if strings.Contains(filter, "(member="+member+")") {
				found = append(found, group)
				break
			}
		}
	}
	if len(found) > limit {
		return nil, errors.New("size limit exceeded")
	}
	return found, nil
}

// Nested groups count only when enabled, a cycle ends, each level is one
// search, membership nested past the bound grants nothing, and a user in
// too many groups is refused rather than given a partial view.
func TestMemberGroupsExpandsNestingWithinBounds(t *testing.T) {
	const erin = "uid=erin,ou=people,dc=acme,dc=test"
	directory := &fakeGroups{members: map[string][]string{
		"cn=release,ou=groups,dc=acme,dc=test":  {erin},
		"cn=platform,ou=groups,dc=acme,dc=test": {"cn=release,ou=groups,dc=acme,dc=test"},
		"cn=Writers,ou=groups,dc=acme,dc=test":  {"cn=platform,ou=groups,dc=acme,dc=test"},
		"cn=loop-a,ou=groups,dc=acme,dc=test":   {"cn=loop-b,ou=groups,dc=acme,dc=test"},
		"cn=loop-b,ou=groups,dc=acme,dc=test":   {"cn=loop-a,ou=groups,dc=acme,dc=test", erin},
	}}
	c := valid()
	direct, err := memberGroups(directory.search, c, erin)
	if err != nil || len(direct) != 2 || !direct["cn=release,ou=groups,dc=acme,dc=test"] || !direct["cn=loop-b,ou=groups,dc=acme,dc=test"] || directory.searches != 1 {
		t.Fatal("direct groups", direct, err, directory.searches)
	}
	c.NestedGroups = true
	directory.searches = 0
	nested, err := memberGroups(directory.search, c, erin)
	if err != nil || len(nested) != 5 || !nested["cn=writers,ou=groups,dc=acme,dc=test"] || !nested["cn=loop-a,ou=groups,dc=acme,dc=test"] || directory.searches != 4 {
		t.Fatal("nested groups", nested, err, directory.searches)
	}
	// A chain longer than the bound stops after maxSearches searches.
	chain := &fakeGroups{members: map[string][]string{}}
	member := erin
	for n := 0; n < maxSearches+2; n++ {
		group := "cn=g" + strconv.Itoa(n) + ",ou=groups,dc=acme,dc=test"
		chain.members[group] = []string{member}
		member = group
	}
	deep, err := memberGroups(chain.search, c, erin)
	if err != nil || len(deep) != maxSearches || deep["cn=g"+strconv.Itoa(maxSearches)+",ou=groups,dc=acme,dc=test"] || chain.searches != maxSearches {
		t.Fatal("nesting bound", len(deep), err, chain.searches)
	}
	// More groups than the bound refuse the sign-in.
	wide := &fakeGroups{members: map[string][]string{}}
	for n := 0; n < maxGroups; n++ {
		wide.members["cn=w"+strconv.Itoa(n)+",ou=groups,dc=acme,dc=test"] = []string{erin}
	}
	wide.members["cn=outer,ou=groups,dc=acme,dc=test"] = []string{"cn=w0,ou=groups,dc=acme,dc=test"}
	if _, err := memberGroups(wide.search, c, erin); !errors.Is(err, errTooManyGroups) {
		t.Fatal("too many groups", err)
	}
}
