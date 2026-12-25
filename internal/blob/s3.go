// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// S3Config names an S3-compatible bucket that holds every object durably
// (ADR 0132). Local storage then serves as a verified cache.
type S3Config struct {
	Endpoint  string `json:"endpoint"`
	Bucket    string `json:"bucket"`
	Region    string `json:"region"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"access_key_id"`
	SecretKey string `json:"secret_access_key"`
	// PartBytes is the multipart upload part size; zero means 64 MiB.
	PartBytes int64 `json:"part_bytes,omitempty"`
	// Versioned requires bucket versioning: a copy that fails verification
	// is then recovered from an earlier version (ADR 0134).
	Versioned bool `json:"require_versioning,omitempty"`
	// Retention places S3 Object Lock retention on every object stored.
	Retention *S3Retention `json:"retention,omitempty"`
	// StorageClass is the S3 storage class for bucket copies, such as
	// STANDARD_IA; empty uses the bucket's default (ADR 0136).
	StorageClass string `json:"storage_class,omitempty"`
}

// S3Retention is the Object Lock mode and period for stored objects.
type S3Retention struct {
	Mode string `json:"mode"` // COMPLIANCE or GOVERNANCE
	Days int    `json:"days"`
}

// ErrRemote reports an object store failure; nothing is published.
var ErrRemote = errors.New("object store request failed")

var (
	bucketRule = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRule = regexp.MustCompile(`^([a-z0-9][a-z0-9._-]{0,62}/){0,4}$`)
	regionRule = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// S3 is a minimal SigV4 client for object PUT (single or multipart), HEAD,
// GET and DELETE against one bucket.
type S3 struct {
	base   *url.URL
	cfg    S3Config
	client *http.Client
}

// NewS3 validates the configuration. Plain HTTP is accepted only for a
// loopback endpoint.
func NewS3(cfg S3Config, client *http.Client) (*S3, error) {
	u, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("the object store endpoint must be an https URL without a path")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("plain-HTTP object stores must be on loopback")
		}
	}
	if !bucketRule.MatchString(cfg.Bucket) || !prefixRule.MatchString(cfg.Prefix) || !regionRule.MatchString(cfg.Region) || cfg.AccessKey == "" || cfg.SecretKey == "" ||
		len(cfg.AccessKey) > 256 || len(cfg.SecretKey) > 256 {
		return nil, errors.New("supply a bucket, region, optional slash-terminated prefix and credentials")
	}
	if r := cfg.Retention; r != nil && (r.Mode != "COMPLIANCE" && r.Mode != "GOVERNANCE" || r.Days < 1 || r.Days > 36500) {
		return nil, errors.New("retention needs mode COMPLIANCE or GOVERNANCE and 1-36500 days")
	}
	if cfg.StorageClass != "" && !regexp.MustCompile(`^[A-Z][A-Z_]{1,31}$`).MatchString(cfg.StorageClass) {
		return nil, errors.New("the storage class must be an S3 storage class name such as STANDARD_IA")
	}
	if cfg.PartBytes == 0 {
		cfg.PartBytes = 64 << 20
	}
	if cfg.PartBytes < 5<<20 || cfg.PartBytes > 5<<30 {
		return nil, errors.New("multipart parts must be 5 MiB to 5 GiB")
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Hour, Transport: watchedTransport{next: http.DefaultTransport, patience: storePatience}}
	}
	return &S3{base: u, cfg: cfg, client: client}, nil
}

// Key is an object's key in the bucket.
func (s *S3) Key(tenant, digest string) string {
	return s.cfg.Prefix + tenant + "/sha256/" + digest[:2] + "/" + digest
}

func (s *S3) request(ctx context.Context, method, key string, query url.Values, body io.Reader, length int64, sha string, header http.Header) (*http.Response, error) {
	u := *s.base
	u.Path = "/" + s.cfg.Bucket + "/" + key
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if body != nil {
		req.ContentLength = length
	}
	crypt.SignAWSV4(req, s.cfg.AccessKey, s.cfg.SecretKey, s.cfg.Region, "s3", sha, time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRemote, err)
	}
	return resp, nil
}

func remoteStatus(resp *http.Response) error {
	detail, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fs.ErrNotExist
	}
	return fmt.Errorf("%w: %s %s", ErrRemote, resp.Status, strings.TrimSpace(string(detail)))
}

func (s *S3) lockHeaders(h http.Header) http.Header {
	if h == nil {
		h = http.Header{}
	}
	if s.cfg.StorageClass != "" {
		h.Set("X-Amz-Storage-Class", s.cfg.StorageClass)
	}
	if r := s.cfg.Retention; r != nil {
		h.Set("X-Amz-Object-Lock-Mode", r.Mode)
		h.Set("X-Amz-Object-Lock-Retain-Until-Date", time.Now().UTC().AddDate(0, 0, r.Days).Format(time.RFC3339))
	}
	return h
}

func checksumHeader(digest string) (http.Header, error) {
	raw, err := hex.DecodeString(digest)
	if err != nil {
		return nil, err
	}
	return http.Header{"X-Amz-Checksum-Sha256": {base64.StdEncoding.EncodeToString(raw)}}, nil
}

// CheckBucket confirms the bucket's versioning and Object Lock settings
// match the configuration.
func (s *S3) CheckBucket(ctx context.Context) error {
	get := func(query string) (string, error) {
		u := *s.base
		u.Path = "/" + s.cfg.Bucket
		u.RawQuery = query
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", err
		}
		crypt.SignAWSV4(req, s.cfg.AccessKey, s.cfg.SecretKey, s.cfg.Region, "s3", crypt.EmptySHA256, time.Now())
		resp, err := s.client.Do(req)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrRemote, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%w: %s %s", ErrRemote, resp.Status, body)
		}
		return string(body), nil
	}
	if s.cfg.Versioned || s.cfg.Retention != nil {
		body, err := get("versioning")
		if err != nil {
			return err
		}
		if !strings.Contains(body, "<Status>Enabled</Status>") {
			return errors.New("the object store bucket must have versioning enabled")
		}
	}
	if s.cfg.Retention != nil {
		body, err := get("object-lock")
		if err != nil {
			return err
		}
		if !strings.Contains(body, "<ObjectLockEnabled>Enabled</ObjectLockEnabled>") {
			return errors.New("the object store bucket must have Object Lock enabled")
		}
	}
	return nil
}

// Versioned reports whether the configuration requires bucket versioning.
func (s *S3) Versioned() bool { return s.cfg.Versioned || s.cfg.Retention != nil }

// Versions lists an object's version IDs, newest first.
func (s *S3) Versions(ctx context.Context, key string) ([]string, error) {
	u := *s.base
	u.Path = "/" + s.cfg.Bucket
	u.RawQuery = url.Values{"versions": {""}, "prefix": {key}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	crypt.SignAWSV4(req, s.cfg.AccessKey, s.cfg.SecretKey, s.cfg.Region, "s3", crypt.EmptySHA256, time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRemote, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, remoteStatus(resp)
	}
	defer resp.Body.Close()
	var listing struct {
		Versions []struct {
			Key          string `xml:"Key"`
			VersionID    string `xml:"VersionId"`
			LastModified string `xml:"LastModified"`
		} `xml:"Version"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&listing); err != nil {
		return nil, fmt.Errorf("%w: version listing", ErrRemote)
	}
	out := []string{}
	for _, v := range listing.Versions {
		if v.Key == key && v.VersionID != "" && v.VersionID != "null" {
			out = append(out, v.VersionID)
		}
	}
	return out, nil
}

// Head returns an object's size, or fs.ErrNotExist.
func (s *S3) Head(ctx context.Context, key string) (int64, error) {
	resp, err := s.request(ctx, http.MethodHead, key, nil, nil, 0, crypt.EmptySHA256, nil)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, remoteStatus(resp)
	}
	resp.Body.Close()
	return resp.ContentLength, nil
}

// PutFile stores size bytes of f, whose SHA-256 is digest, and confirms the
// object's size afterwards. The store verifies every request body against
// its signed SHA-256.
func (s *S3) PutFile(ctx context.Context, key string, f *os.File, size int64, digest string) error {
	if size <= s.cfg.PartBytes {
		header, err := checksumHeader(digest)
		if err != nil {
			return err
		}
		resp, err := s.request(ctx, http.MethodPut, key, nil, io.NewSectionReader(f, 0, size), size, digest, s.lockHeaders(header))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return remoteStatus(resp)
		}
		resp.Body.Close()
	} else if err := s.putMultipart(ctx, key, f, size); err != nil {
		return err
	}
	stored, err := s.Head(ctx, key)
	if err != nil {
		return err
	}
	if stored != size {
		return fmt.Errorf("%w: stored size %d, want %d", ErrRemote, stored, size)
	}
	return nil
}

func (s *S3) putMultipart(ctx context.Context, key string, f *os.File, size int64) error {
	resp, err := s.request(ctx, http.MethodPost, key, url.Values{"uploads": {""}}, nil, 0, crypt.EmptySHA256,
		s.lockHeaders(http.Header{"X-Amz-Checksum-Algorithm": {"SHA256"}}))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return remoteStatus(resp)
	}
	var created struct {
		UploadID string `xml:"UploadId"`
	}
	err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&created)
	resp.Body.Close()
	if err != nil || created.UploadID == "" {
		return fmt.Errorf("%w: no upload id", ErrRemote)
	}
	abort := func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if resp, err := s.request(cleanup, http.MethodDelete, key, url.Values{"uploadId": {created.UploadID}}, nil, 0, crypt.EmptySHA256, nil); err == nil {
			resp.Body.Close()
		}
	}
	type part struct {
		Number   int    `xml:"PartNumber"`
		ETag     string `xml:"ETag"`
		Checksum string `xml:"ChecksumSHA256"`
	}
	var parts []part
	for offset, number := int64(0), 1; offset < size; offset, number = offset+s.cfg.PartBytes, number+1 {
		length := min(s.cfg.PartBytes, size-offset)
		h := crypt.SHA256()
		if _, err := io.Copy(h, io.NewSectionReader(f, offset, length)); err != nil {
			abort()
			return err
		}
		partDigest := hex.EncodeToString(h.Sum(nil))
		header, err := checksumHeader(partDigest)
		if err != nil {
			abort()
			return err
		}
		resp, err := s.request(ctx, http.MethodPut, key, url.Values{"partNumber": {strconv.Itoa(number)}, "uploadId": {created.UploadID}},
			io.NewSectionReader(f, offset, length), length, partDigest, header)
		if err != nil {
			abort()
			return err
		}
		if resp.StatusCode != http.StatusOK {
			abort()
			return remoteStatus(resp)
		}
		parts = append(parts, part{Number: number, ETag: resp.Header.Get("ETag"), Checksum: header.Get("X-Amz-Checksum-Sha256")})
		resp.Body.Close()
	}
	body, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"CompleteMultipartUpload"`
		Parts   []part   `xml:"Part"`
	}{Parts: parts})
	if err != nil {
		abort()
		return err
	}
	resp, err = s.request(context.WithValue(ctx, workKey{}, size), http.MethodPost, key, url.Values{"uploadId": {created.UploadID}}, bytes.NewReader(body), int64(len(body)), crypt.Digest(body), nil)
	if err != nil {
		abort()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		abort()
		return remoteStatus(resp)
	}
	// A 200 response may still carry an error document.
	detail, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if bytes.Contains(detail, []byte("<Error>")) {
		abort()
		return fmt.Errorf("%w: %s", ErrRemote, detail)
	}
	return nil
}

// GetTo copies an object (at most limit bytes) into w.
func (s *S3) GetTo(ctx context.Context, key string, w io.Writer, limit int64) (int64, error) {
	return s.GetVersionTo(ctx, key, "", w, limit)
}

// GetVersionTo copies one version of an object (the current one when
// version is empty) into w.
func (s *S3) GetVersionTo(ctx context.Context, key, version string, w io.Writer, limit int64) (int64, error) {
	var query url.Values
	if version != "" {
		query = url.Values{"versionId": {version}}
	}
	resp, err := s.request(ctx, http.MethodGet, key, query, nil, 0, crypt.EmptySHA256, nil)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, remoteStatus(resp)
	}
	defer resp.Body.Close()
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return n, fmt.Errorf("%w: %v", ErrRemote, err)
	}
	if n > limit {
		return n, ErrLimit
	}
	return n, nil
}

// Delete removes an object; a missing object is not an error.
func (s *S3) Delete(ctx context.Context, key string) error {
	resp, err := s.request(ctx, http.MethodDelete, key, nil, nil, 0, crypt.EmptySHA256, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return remoteStatus(resp)
	}
	resp.Body.Close()
	return nil
}
