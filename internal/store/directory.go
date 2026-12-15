// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"ctlplne.dev/cratectl/internal/directory"
	"github.com/jackc/pgx/v5"
)

// DirectorySettings is a tenant's LDAP directory and whether it is enabled.
type DirectorySettings struct {
	Config   directory.Config `json:"config"`
	Enabled  bool             `json:"enabled"`
	Revision int64            `json:"revision"`
}

// SetDirectory replaces the tenant's directory; administrators only.
func (s *Store) SetDirectory(ctx context.Context, i Identity, d DirectorySettings) (DirectorySettings, error) {
	if i.Role != "admin" {
		return d, ErrDenied
	}
	if err := d.Config.Validate(); err != nil {
		return d, ErrConflict
	}
	raw, err := json.Marshal(d.Config)
	if err != nil {
		return d, err
	}
	_, err = s.Mutate(ctx, i, "", "", "identity.directory.changed", func(tx pgx.Tx) (any, int, error) {
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.ldap_directories(tenant,config,enabled,revision) VALUES($1,$2,$3,1)
 ON CONFLICT(tenant) DO UPDATE SET config=excluded.config,enabled=excluded.enabled,revision=cratectl.ldap_directories.revision+1 RETURNING revision`, i.Tenant, raw, d.Enabled).Scan(&d.Revision); err != nil {
			return nil, 0, err
		}
		return map[string]any{"url": d.Config.URL, "enabled": d.Enabled, "revision": d.Revision, "role_mappings": d.Config.RoleMappings}, 200, nil
	})
	return d, err
}

// Directory reads a tenant's enabled directory for authentication, or the
// directory itself for an administrator.
func (s *Store) Directory(ctx context.Context, tenant string) (DirectorySettings, error) {
	var d DirectorySettings
	if !tenantPattern.MatchString(tenant) {
		return d, ErrNotFound
	}
	err := s.Tx(ctx, Identity{Tenant: tenant, Actor: "directory"}, false, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT config,enabled,revision FROM cratectl.ldap_directories WHERE tenant=$1`, tenant).Scan(&raw, &d.Enabled, &d.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if json.Unmarshal(raw, &d.Config) != nil {
			return errors.New("invalid durable directory")
		}
		return nil
	})
	return d, err
}

// RecordDirectoryLogin journals a directory sign-in that created a session.
func (s *Store) RecordDirectoryLogin(ctx context.Context, i Identity) error {
	_, err := s.mutateIntent(ctx, i, "", "", "identity.directory.login", false, func(pgx.Tx) (any, int, error) {
		return map[string]any{"actor": i.Actor, "role": i.Role, "source": "ldap"}, 200, nil
	})
	return err
}
