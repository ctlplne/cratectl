// SPDX-License-Identifier: BUSL-1.1

// Package directory authenticates users against a tenant's LDAP directory
// and maps their groups to cratectl roles.
package directory

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/go-ldap/ldap/v3"
)

var (
	// ErrInvalid is any failed bind; callers do not learn why.
	ErrInvalid = errors.New("directory authentication failed")
	// ErrNoRole is a valid user in no mapped group.
	ErrNoRole = errors.New("the directory user has no mapped cratectl role")

	userName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	roles    = map[string]int{"reader": 1, "writer": 2, "admin": 3}
)

// Config is a tenant's directory.
type Config struct {
	URL            string            `json:"url"`
	UserDNTemplate string            `json:"user_dn_template"`
	GroupBaseDN    string            `json:"group_base_dn"`
	GroupFilter    string            `json:"group_filter"`
	RoleMappings   map[string]string `json:"role_mappings"`
	CAPEM          string            `json:"ca_pem,omitempty"`
}

// Validate requires an encrypted or local connection, a user DN template
// with one {user}, a group search with {dn} and role mappings.
func (c Config) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(c.URL) > 1024 {
		return errors.New("use an ldaps://, ldap:// (StartTLS) or ldapi:// URL without credentials")
	}
	switch u.Scheme {
	case "ldaps", "ldap":
		if u.Host == "" {
			return errors.New("name the directory host")
		}
	case "ldapi":
		// A local socket: ldapi:///absolute/socket/path.
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return errors.New("name an ldapi socket as ldapi:///absolute/path")
		}
	default:
		return errors.New("use an ldaps://, ldap:// (StartTLS) or ldapi:// URL")
	}
	if strings.Count(c.UserDNTemplate, "{user}") != 1 || len(c.UserDNTemplate) > 512 || c.GroupBaseDN == "" || len(c.GroupBaseDN) > 512 ||
		strings.Count(c.GroupFilter, "{dn}") != 1 || len(c.GroupFilter) > 512 || len(c.RoleMappings) == 0 || len(c.RoleMappings) > 64 || len(c.CAPEM) > 64<<10 {
		return errors.New("supply user_dn_template with {user}, group_base_dn, group_filter with {dn} and 1–64 role mappings")
	}
	if _, err := ldap.CompileFilter(strings.ReplaceAll(c.GroupFilter, "{dn}", "x")); err != nil {
		return errors.New("group_filter is not a valid LDAP filter")
	}
	for group, role := range c.RoleMappings {
		if group == "" || len(group) > 512 || roles[role] == 0 {
			return errors.New("map group DNs to reader, writer or admin")
		}
	}
	return nil
}

// ValidUser accepts names that are also cratectl actor names.
func ValidUser(user string) bool { return userName.MatchString(user) }

// Authenticate binds as the user and returns the most privileged role of
// the mapped groups the user belongs to.
func Authenticate(ctx context.Context, c Config, user, password string) (string, error) {
	if !ValidUser(user) || password == "" || len(password) > 1024 || c.Validate() != nil {
		return "", ErrInvalid
	}
	u, _ := url.Parse(c.URL)
	options := []ldap.DialOpt{}
	if u.Scheme != "ldapi" && c.CAPEM != "" {
		tlsConfig, err := crypt.TLSWithCA([]byte(c.CAPEM))
		if err != nil {
			return "", ErrInvalid
		}
		tlsConfig.ServerName = u.Hostname()
		options = append(options, ldap.DialWithTLSConfig(tlsConfig))
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	conn, err := ldap.DialURL(c.URL, options...)
	if err != nil {
		return "", ErrInvalid
	}
	defer conn.Close()
	conn.SetTimeout(time.Until(deadline))
	if u.Scheme == "ldap" {
		var tlsConfig = crypt.DefaultTLS()
		if c.CAPEM != "" {
			if tlsConfig, err = crypt.TLSWithCA([]byte(c.CAPEM)); err != nil {
				return "", ErrInvalid
			}
		}
		tlsConfig.ServerName = u.Hostname()
		if err := conn.StartTLS(tlsConfig); err != nil {
			return "", ErrInvalid
		}
	}
	dn := strings.ReplaceAll(c.UserDNTemplate, "{user}", ldap.EscapeDN(user))
	if err := conn.Bind(dn, password); err != nil {
		return "", ErrInvalid
	}
	search := ldap.NewSearchRequest(c.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 256, 10, false,
		strings.ReplaceAll(c.GroupFilter, "{dn}", ldap.EscapeFilter(dn)), []string{"dn"}, nil)
	result, err := conn.Search(search)
	if err != nil {
		return "", ErrInvalid
	}
	best := ""
	for _, entry := range result.Entries {
		for group, role := range c.RoleMappings {
			if strings.EqualFold(entry.DN, group) && roles[role] > roles[best] {
				best = role
			}
		}
	}
	if best == "" {
		return "", ErrNoRole
	}
	return best, nil
}
