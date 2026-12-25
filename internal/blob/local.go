// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/spans"
)

var namespace = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var ErrLimit = errors.New("object exceeds configured upload limit")
var ErrDigest = errors.New("declared digest does not match uploaded bytes")
var ErrLength = errors.New("declared length does not match uploaded bytes")
var ErrIntegrity = errors.New("stored object integrity failure")

type Object struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}
type Local struct {
	root string
	max  int64
	// remote, when set, holds every object durably (ADR 0132); local
	// files are then a verified cache restored from it on demand.
	remote *S3
	// sealing, when set, encrypts every bucket copy (ADR 0133).
	sealing *crypt.Keyring
	// verified remembers files whose full hash matched (ADR 0154).
	verified *verifiedReads
	// keep, when set, keeps a part of the disk free (ADR 0266).
	keep *keeper
}

// SetRemote makes an S3-compatible bucket the durable store; with a
// keyring, bucket copies are envelope-encrypted.
func (s *Local) SetRemote(r *S3, sealing *crypt.Keyring) { s.remote, s.sealing = r, sealing }

// Remote returns the durable object store, if any.
func (s *Local) Remote() *S3 { return s.remote }

// pushRemote stores a committed local object in the bucket unless the
// bucket already holds it at that size, and confirms it.
func (s *Local) pushRemote(ctx context.Context, tenant, digest string, size int64) error {
	key := s.remote.Key(tenant, digest)
	want := size
	if s.sealing != nil {
		want = crypt.EnvelopeSize(size, s.sealing.Current)
	}
	if stored, err := s.remote.Head(ctx, key); err == nil && stored == want {
		return nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := s.Open(tenant, digest)
	if err != nil {
		return err
	}
	defer f.Close()
	if s.sealing == nil {
		return s.remote.PutFile(ctx, key, f, size, digest)
	}
	// Seal into a private temporary file, hashing the ciphertext the
	// bucket must verify.
	sealed, err := os.CreateTemp(s.root, ".seal-")
	if err != nil {
		return err
	}
	defer os.Remove(sealed.Name())
	defer sealed.Close()
	h := crypt.SHA256()
	if err := s.sealing.Seal(io.MultiWriter(sealed, h), io.NewSectionReader(f, 0, size), size); err != nil {
		return err
	}
	return s.remote.PutFile(ctx, key, sealed, want, hex.EncodeToString(h.Sum(nil)))
}

// restore copies a missing local object back from the bucket through Put,
// which verifies its digest and size before it becomes visible. With bucket
// versioning, a current copy that fails verification is recovered from the
// newest earlier version that verifies (ADR 0134).
func (s *Local) restore(ctx context.Context, tenant, digest string, size int64) error {
	// Room comes first, so that the bucket's answer does not wait for it.
	if err := s.room(ctx, size); err != nil {
		return full(ctx, err)
	}
	err := s.restoreVersion(ctx, tenant, digest, size, "")
	if !errors.Is(err, ErrIntegrity) || !s.remote.Versioned() {
		return err
	}
	versions, verr := s.remote.Versions(ctx, s.remote.Key(tenant, digest))
	if verr != nil {
		return err
	}
	for _, version := range versions {
		if rerr := s.restoreVersion(ctx, tenant, digest, size, version); rerr == nil {
			return nil
		}
	}
	return err
}

func (s *Local) restoreVersion(ctx context.Context, tenant, digest string, size int64, version string) error {
	pr, pw := io.Pipe()
	go func() {
		key := s.remote.Key(tenant, digest)
		if s.sealing == nil {
			_, err := s.remote.GetVersionTo(ctx, key, version, pw, size)
			pw.CloseWithError(err)
			return
		}
		cr, cw := io.Pipe()
		go func() {
			_, err := s.remote.GetVersionTo(ctx, key, version, cw, crypt.EnvelopeSize(size, "")+64)
			cw.CloseWithError(err)
		}()
		_, err := s.sealing.Open(pw, cr, size)
		cr.CloseWithError(err)
		if errors.Is(err, crypt.ErrEnvelope) {
			err = fmt.Errorf("%w: %v", ErrIntegrity, err)
		}
		pw.CloseWithError(err)
	}()
	_, err := s.Put(ctx, tenant, pr, digest, size)
	pr.CloseWithError(err)
	if errors.Is(err, ErrDigest) || errors.Is(err, ErrLength) || errors.Is(err, ErrLimit) {
		return fmt.Errorf("%w: object store copy", ErrIntegrity)
	}
	return err
}

func New(root string, max int64) (*Local, error) {
	if max <= 0 || max >= 1<<62 {
		return nil, errors.New("positive object limit required")
	}
	a, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(a, 0700); e != nil {
		return nil, e
	}
	return &Local{root: a, max: max, verified: newVerifiedReads(verifiedEntries, verifiedTTL)}, nil
}
func (s *Local) path(tenant, digest string) (string, error) {
	if !namespace.MatchString(tenant) || len(digest) != 64 {
		return "", errors.New("invalid object identity")
	}
	if _, e := hex.DecodeString(digest); e != nil {
		return "", e
	}
	return filepath.Join(s.root, tenant, "sha256", digest[:2], digest), nil
}
func (s *Local) Open(tenant, digest string) (*os.File, error) {
	_, e := s.path(tenant, digest)
	if e != nil {
		return nil, e
	}
	return s.openRegularFile(tenant, "sha256", digest[:2], digest)
}

// OpenVerified checks the durable bytes before making a response visible. The
// fixed read buffer bounds memory. An unchanged file whose full hash already
// matched within the TTL is not hashed again (ADR 0154).
// OpenVerified is one child span of a traced request ("blob.read").
func (s *Local) OpenVerified(ctx context.Context, tenant, digest string, size int64) (*os.File, error) {
	f, _, err := s.OpenVerifiedHashed(ctx, tenant, digest, size)
	return f, err
}

// OpenVerifiedHashed is OpenVerified that also reports whether it hashed the
// bytes now. It reports false only when the verified-read cache vouched for
// the unchanged file, so that no time was spent hashing (ADR 0199).
func (s *Local) OpenVerifiedHashed(ctx context.Context, tenant, digest string, size int64) (*os.File, bool, error) {
	end := spans.Start(ctx, "blob.read", spans.Internal)
	f, hashed, err := s.openVerified(ctx, tenant, digest, size)
	end(err)
	return f, hashed, err
}

func (s *Local) openVerified(ctx context.Context, tenant, digest string, size int64) (*os.File, bool, error) {
	if size < 0 || size >= 1<<62 {
		return nil, true, ErrIntegrity
	}
	f, err := s.Open(tenant, digest)
	// On a small disk another request may need the room of a copy that was just
	// restored, so try that again.
	for n := 0; n < 3 && errors.Is(err, fs.ErrNotExist) && s.remote != nil; n++ {
		if err = s.restore(ctx, tenant, digest, size); err != nil {
			return nil, true, err
		}
		f, err = s.Open(tenant, digest)
	}
	if err != nil {
		return nil, true, err
	}
	key := tenant + "/" + digest
	before, changed, identified := verifiedIdentity(f)
	if identified && s.verified.known(key, before) {
		return f, false, nil
	}
	s.verified.counted()
	h := crypt.SHA256()
	n, err := io.CopyBuffer(h, io.LimitReader(contextReader{ctx, f}, size+1), make([]byte, 64<<10))
	if err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		s.verified.forget(key)
		f.Close()
		return nil, true, ErrIntegrity
	}
	// Remember only a file that did not change while it was hashed.
	if after, _, ok := verifiedIdentity(f); identified && ok && after == before {
		s.verified.remember(key, before, changed)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, true, err
	}
	return f, true, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}
func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

// Put never buffers an entire object. A published reference is only allowed after
// Put returns successfully. Unreferenced objects are retained for reconciliation.
// Put is one child span of a traced request ("blob.write").
func (s *Local) Put(ctx context.Context, tenant string, r io.Reader, expected string, length int64) (Object, error) {
	end := spans.Start(ctx, "blob.write", spans.Internal)
	o, err := s.put(ctx, tenant, r, expected, length)
	err = full(ctx, err)
	end(err)
	return o, err
}

func (s *Local) put(ctx context.Context, tenant string, r io.Reader, expected string, length int64) (Object, error) {
	if !namespace.MatchString(tenant) {
		return Object{}, errors.New("invalid tenant")
	}
	if e := s.room(ctx, max(length, 0)); e != nil {
		return Object{}, e
	}
	base, e := os.OpenRoot(s.root)
	if e != nil {
		return Object{}, e
	}
	defer base.Close()
	ns, _, e := createCheckedDirectory(base, tenant)
	if e != nil {
		return Object{}, e
	}
	defer ns.Close()
	rootID, e := storageRootIdentity(base, ns, tenant)
	if e != nil {
		return Object{}, e
	}
	stage, _, e := createCheckedDirectory(ns, "staged")
	if e != nil {
		return Object{}, e
	}
	defer stage.Close()
	token, e := crypt.Token()
	if e != nil {
		return Object{}, e
	}
	name := "upload-" + token
	f, e := stage.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return Object{}, e
	}
	defer stage.Remove(name)
	defer f.Close()
	h := crypt.SHA256()
	n, e := io.CopyBuffer(io.MultiWriter(&roomyWriter{Writer: f, ctx: ctx, store: s}, h), io.LimitReader(contextReader{ctx, r}, s.max+1), make([]byte, 64<<10))
	if e != nil {
		return Object{}, e
	}
	if n > s.max {
		return Object{}, ErrLimit
	}
	if length >= 0 && n != length {
		return Object{}, ErrLength
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if expected != "" && expected != digest {
		return Object{}, ErrDigest
	}
	if e = f.Sync(); e != nil {
		return Object{}, e
	}
	stagedInfo, e := f.Stat()
	if e != nil {
		return Object{}, e
	}
	sha, _, e := createCheckedDirectory(ns, "sha256")
	if e != nil {
		return Object{}, e
	}
	defer sha.Close()
	prefix, _, e := createCheckedDirectory(sha, digest[:2])
	if e != nil {
		return Object{}, e
	}
	defer prefix.Close()
	if e = ns.Link("staged/"+name, "sha256/"+digest[:2]+"/"+digest); e != nil {
		if !errors.Is(e, os.ErrExist) {
			return Object{}, e
		}
		if e = s.verifyObject(ctx, tenant, digest, n); e != nil {
			return Object{}, e
		}
		// Replace the verified object with this Put's fresh inode. CAS
		// reclamation removes only the exact inode an inventory observed, so a
		// Put whose reference may still commit always defeats it (ADR 0077).
		if e = ns.Rename("staged/"+name, "sha256/"+digest[:2]+"/"+digest); e != nil {
			return Object{}, e
		}
		replaced, e := prefix.Lstat(digest)
		if e != nil || !replaced.Mode().IsRegular() {
			return Object{}, ErrStorageChanged
		}
		if !os.SameFile(stagedInfo, replaced) {
			// A concurrent duplicate Put may have replaced it again; accept
			// only the exact verified bytes.
			if e = s.verifyObject(ctx, tenant, digest, n); e != nil {
				return Object{}, ErrStorageChanged
			}
		}
	} else {
		// A descriptor comparison also detects replacement of the staging name.
		linked, e := prefix.Lstat(digest)
		if e != nil || !linked.Mode().IsRegular() {
			return Object{}, ErrStorageChanged
		}
		if !os.SameFile(stagedInfo, linked) && s.verifyObject(ctx, tenant, digest, n) != nil {
			// Only a concurrent duplicate Put may replace a fresh link.
			return Object{}, ErrStorageChanged
		}
	}
	for _, dir := range []*os.Root{prefix, sha, stage, ns, base} {
		if e = syncRoot(dir); e != nil {
			return Object{}, e
		}
	}
	if e = f.Close(); e != nil {
		return Object{}, e
	}
	current, e := s.InventoryRoot(tenant)
	if e != nil {
		return Object{}, e
	}
	if current != rootID {
		return Object{}, ErrStorageChanged
	}
	// Recheck the directory layout before references can become visible.
	visible, e := s.Open(tenant, digest)
	if e != nil {
		return Object{}, e
	}
	visible.Close()
	if e = ctx.Err(); e != nil {
		return Object{}, e
	}
	// With an object store, the object is durable only once the bucket
	// confirms it; no reference may be published before then.
	if s.remote != nil {
		if e = s.pushRemote(ctx, tenant, digest, n); e != nil {
			return Object{}, e
		}
	}
	return Object{Digest: digest, Size: n}, nil
}

// AppendUpload reconciles unacknowledged trailing bytes after a crashed chunk
// transaction. The database's committed offset is authoritative.
func (s *Local) AppendUpload(ctx context.Context, tenant, id string, offset int64, r io.Reader) (int64, error) {
	if !namespace.MatchString(tenant) || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(id) || offset < 0 || offset > s.max {
		return 0, errors.New("invalid upload identity")
	}
	dir := filepath.Join(s.root, tenant, "uploads")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return 0, e
	}
	p := filepath.Join(dir, id)
	f, e := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return 0, e
	}
	if st.Size() < offset {
		return 0, errors.New("acknowledged upload bytes missing")
	}
	if e = f.Truncate(offset); e != nil {
		return 0, e
	}
	if _, e = f.Seek(offset, io.SeekStart); e != nil {
		return 0, e
	}
	n, e := io.CopyBuffer(f, io.LimitReader(contextReader{ctx, r}, s.max-offset+1), make([]byte, 64<<10))
	if e != nil || n > s.max-offset {
		f.Truncate(offset)
		if e != nil {
			return 0, e
		}
		return 0, ErrLimit
	}
	if e = f.Sync(); e != nil {
		return 0, e
	}
	if e = syncDir(dir); e != nil {
		return 0, e
	}
	return offset + n, nil
}
func (s *Local) FinishUpload(ctx context.Context, tenant, id, digest string, size int64) (Object, error) {
	if !namespace.MatchString(tenant) || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(id) {
		return Object{}, errors.New("invalid upload identity")
	}
	f, e := s.openRegularFile(tenant, "uploads", id)
	if e != nil {
		return Object{}, e
	}
	defer f.Close()
	return s.Put(ctx, tenant, f, digest, size)
}

// verifyObject streams the object at digest and requires exactly n bytes with
// that digest.
func (s *Local) verifyObject(ctx context.Context, tenant, digest string, n int64) error {
	existing, e := s.Open(tenant, digest)
	if e != nil {
		return e
	}
	defer existing.Close()
	check := crypt.SHA256()
	size, e := io.CopyBuffer(check, io.LimitReader(contextReader{ctx, existing}, n+1), make([]byte, 64<<10))
	if e != nil || size != n || hex.EncodeToString(check.Sum(nil)) != digest {
		s.verified.forget(tenant + "/" + digest)
		return fmt.Errorf("%w: existing object", ErrIntegrity)
	}
	return nil
}
