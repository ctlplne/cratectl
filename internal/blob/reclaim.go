// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"os"
	"regexp"
)

// StagedFile is the exact inventory observation a reclamation may remove.
// Area is empty for a staging file under staged/, or "uploads" for a legacy
// upload file under uploads/ (ADR 0078). It is omitted for staging files so
// their previews and recorded jobs are unchanged.
type StagedFile struct {
	Area         string `json:"area,omitempty"`
	Name         string `json:"name"`
	FileIdentity string `json:"file_identity"`
	Size         int64  `json:"size"`
	ModifiedNS   int64  `json:"modified_ns"`
}

// ValidStagingName reports whether name is one of the generated staging names
// that the local store creates under staged/.
func ValidStagingName(name string) bool { return repairStageName.MatchString(name) }

// ValidReclaimFile reports whether the observation names a file the staging
// reclaimer may consider: a generated staging name under staged/, or an
// old-protocol upload identifier under uploads/.
func ValidReclaimFile(f StagedFile) bool {
	switch f.Area {
	case "":
		return ValidStagingName(f.Name)
	case "uploads":
		return uploadID.MatchString(f.Name)
	}
	return false
}

// Directory names the tenant directory that holds the file.
func (f StagedFile) Directory() string {
	if f.Area == "uploads" {
		return "uploads"
	}
	return "staged"
}

// ReclaimStaged removes one abandoned staging or legacy upload file only if the
// tenant storage root and the file's identity, size and modification time
// still equal the observation. It never follows links and never touches
// sha256/. The result is "removed", "absent" (no such name) or "changed".
func (s *Local) ReclaimStaged(ctx context.Context, tenant, rootID string, want StagedFile) (string, error) {
	if !ValidReclaimFile(want) || want.Size < 0 || len(want.FileIdentity) != 64 {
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
	stage, _, e := checkedDirectory(root, want.Directory())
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

// CASFile is the exact inventory observation of one content-addressed object.
type CASFile struct {
	Digest       string `json:"digest"`
	FileIdentity string `json:"file_identity"`
	Size         int64  `json:"size"`
	ModifiedNS   int64  `json:"modified_ns"`
}

// ValidQuarantineName reports whether name is a CAS reclamation quarantine
// name under staged/. The staging reclaimer never matches these names.
func ValidQuarantineName(name string) bool { return quarantineName.MatchString(name) }

var quarantineName = regexp.MustCompile(`^reclaim-[A-Za-z0-9_-]{43}$`)

func (want CASFile) matches(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Size() == want.Size && info.ModTime().UnixNano() == want.ModifiedNS && fileIdentity(info) == want.FileIdentity
}

// ReclaimCAS removes one CAS object only if the inode at its name is exactly
// the inventory observation. It first renames the object to the given
// quarantine name, then compares the renamed inode, so a concurrent Put that
// replaced the object is restored instead of removed (ADR 0077). Repeating a
// call with the same arguments after a crash finishes the same decision.
// The result is "removed", "absent" or "changed".
func (s *Local) ReclaimCAS(ctx context.Context, tenant, rootID string, want CASFile, quarantine string) (string, error) {
	if !digestName.MatchString(want.Digest) || want.Size < 0 || len(want.FileIdentity) != 64 || !ValidQuarantineName(quarantine) {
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
	stage, _, e := createCheckedDirectory(root, "staged")
	if e != nil {
		return "", e
	}
	defer stage.Close()
	object := "sha256/" + want.Digest[:2] + "/" + want.Digest
	held, e := stage.Lstat(quarantine)
	switch {
	case errors.Is(e, os.ErrNotExist):
		current, e := root.Lstat(object)
		if errors.Is(e, os.ErrNotExist) {
			// A crash after the local removal may have left the bucket copy.
			if s.remote != nil {
				if e = s.reclaimRemote(ctx, tenant, want.Digest, root, object); e != nil {
					return "", e
				}
			}
			return "absent", nil
		}
		if e != nil {
			return "", e
		}
		if !want.matches(current) {
			return "changed", nil
		}
		if e = ctx.Err(); e != nil {
			return "", e
		}
		if e = root.Rename(object, "staged/"+quarantine); e != nil {
			if errors.Is(e, os.ErrNotExist) {
				return "absent", nil
			}
			return "", e
		}
		if held, e = stage.Lstat(quarantine); e != nil {
			return "", e
		}
	case e != nil:
		return "", e
	}
	if !held.Mode().IsRegular() {
		return "", ErrStorageChanged
	}
	result := "removed"
	if !want.matches(held) {
		// A Put replaced the object before the rename. Put verified these
		// bytes, so restore the name unless a newer Put already recreated it.
		result = "changed"
		if e = root.Link("staged/"+quarantine, object); e != nil && !errors.Is(e, os.ErrExist) {
			return "", e
		}
		if e = syncObjectDirectory(root, want.Digest); e != nil {
			return "", e
		}
	}
	if e = stage.Remove(quarantine); e != nil && !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	if e = syncRoot(stage); e != nil {
		return "", e
	}
	if result == "removed" {
		if e = syncObjectDirectory(root, want.Digest); e != nil && !errors.Is(e, os.ErrNotExist) {
			return "", e
		}
	}
	if s.remote != nil && result == "removed" {
		if e = s.reclaimRemote(ctx, tenant, want.Digest, root, object); e != nil {
			return "", e
		}
	}
	return result, nil
}

// reclaimRemote removes the bucket copy of a reclaimed object (with
// versioning, a delete marker; retained versions stay until their
// retention ends). A concurrent Put of the same bytes links its local copy
// before checking the bucket, so if the name exists again after the
// delete, the object is pushed back.
func (s *Local) reclaimRemote(ctx context.Context, tenant, digest string, root *os.Root, object string) error {
	if e := s.remote.Delete(ctx, s.remote.Key(tenant, digest)); e != nil {
		return e
	}
	info, e := root.Lstat(object)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	return s.pushRemote(ctx, tenant, digest, info.Size())
}

func syncObjectDirectory(root *os.Root, digest string) error {
	sha, _, e := checkedDirectory(root, "sha256")
	if e != nil {
		return e
	}
	defer sha.Close()
	prefix, _, e := checkedDirectory(sha, digest[:2])
	if e != nil {
		return e
	}
	defer prefix.Close()
	return syncRoot(prefix)
}
