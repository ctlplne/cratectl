// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"os"
)

// StagedFile is the exact inventory observation a reclamation may remove.
type StagedFile struct {
	Name         string `json:"name"`
	FileIdentity string `json:"file_identity"`
	Size         int64  `json:"size"`
	ModifiedNS   int64  `json:"modified_ns"`
}

// ValidStagingName reports whether name is one of the generated staging names
// that the local store creates under staged/.
func ValidStagingName(name string) bool { return repairStageName.MatchString(name) }

// ReclaimStaged removes one abandoned staging file only if the tenant storage
// root and the file's identity, size and modification time still equal the
// observation. It never follows links and never touches sha256/ or uploads/.
// The result is "removed", "absent" (no such name) or "changed".
func (s *Local) ReclaimStaged(ctx context.Context, tenant, rootID string, want StagedFile) (string, error) {
	if !ValidStagingName(want.Name) || want.Size < 0 || len(want.FileIdentity) != 64 {
		return "", ErrUnsupported
	}
	if e := ctx.Err(); e != nil {
		return "", e
	}
	root, id, e := s.tenantRoot(tenant)
	if root != nil {
		defer root.Close()
	}
	if e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return "", ErrStorageChanged
		}
		return "", e
	}
	if id != rootID {
		return "", ErrStorageChanged
	}
	stage, _, e := checkedDirectory(root, "staged")
	if errors.Is(e, os.ErrNotExist) {
		return "absent", nil
	}
	if e != nil {
		return "", e
	}
	defer stage.Close()
	info, e := stage.Lstat(want.Name)
	if errors.Is(e, os.ErrNotExist) {
		return "absent", nil
	}
	if e != nil {
		return "", e
	}
	if !info.Mode().IsRegular() || info.Size() != want.Size || info.ModTime().UnixNano() != want.ModifiedNS || fileIdentity(info) != want.FileIdentity {
		return "changed", nil
	}
	if e = ctx.Err(); e != nil {
		return "", e
	}
	if e = stage.Remove(want.Name); e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return "absent", nil
		}
		return "", e
	}
	if e = syncRoot(stage); e != nil {
		return "", e
	}
	return "removed", nil
}
