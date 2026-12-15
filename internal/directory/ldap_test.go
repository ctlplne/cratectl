// SPDX-License-Identifier: BUSL-1.1
package directory

import (
	"context"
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
}

// Names that could alter a DN or filter never reach the directory.
func TestAuthenticateRefusesUnsafeNames(t *testing.T) {
	for _, user := range []string{"", "Alice", "a*", "a)(uid=*", "a,ou=x", "a\\"} {
		if _, err := Authenticate(context.Background(), valid(), user, "secret"); err != ErrInvalid {
			t.Fatal("contacted the directory for", user, err)
		}
	}
}
