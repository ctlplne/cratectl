// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Bucket copy audit and repair (ADR 0189). Every committed object is pushed
// to the object store; these find and restore bucket copies that went
// missing or changed, and fill the bucket for objects stored before it was
// configured.

// Bucket copy states.
const (
	BucketPresent    = "present"
	BucketMissing    = "missing"
	BucketMismatched = "mismatched"
)

// BucketState reports whether the object store holds an object at its
// expected size. A sealed copy may use any key the keyring ever held, so its
// size must be the envelope size under a key ID of some length.
func (s *Local) BucketState(ctx context.Context, tenant, digest string, size int64) (string, error) {
	if s.remote == nil {
		return "", ErrNoObjectStore
	}
	stored, err := s.remote.Head(ctx, s.remote.Key(tenant, digest))
	if errors.Is(err, fs.ErrNotExist) {
		return BucketMissing, nil
	}
	if err != nil {
		return "", err
	}
	if s.sealing == nil {
		if stored == size {
			return BucketPresent, nil
		}
		return BucketMismatched, nil
	}
	for length := 1; length <= 64; length++ {
		if stored == crypt.EnvelopeSize(size, strings.Repeat("k", length)) {
			return BucketPresent, nil
		}
	}
	return BucketMismatched, nil
}

// RepairBucket restores an object's bucket copy from its local copy when the
// bucket lacks it at its expected size. The local bytes are verified first,
// so a corrupt local copy never replaces a bucket copy. It answers the
// object's state: present, repaired, no_local_copy or local_copy_corrupt.
func (s *Local) RepairBucket(ctx context.Context, tenant, digest string, size int64) (string, error) {
	state, err := s.BucketState(ctx, tenant, digest, size)
	if err != nil || state == BucketPresent {
		return state, err
	}
	f, err := s.Open(tenant, digest)
	if errors.Is(err, fs.ErrNotExist) {
		return "no_local_copy", nil
	}
	if err != nil {
		return "", err
	}
	h := crypt.SHA256()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	f.Close()
	if err != nil {
		return "", err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return "local_copy_corrupt", nil
	}
	if err := s.pushRemote(ctx, tenant, digest, size); err != nil {
		return "", err
	}
	if state, err = s.BucketState(ctx, tenant, digest, size); err != nil {
		return "", err
	}
	if state != BucketPresent {
		return "", errors.New("the object store did not confirm the repaired copy")
	}
	return "repaired", nil
}
