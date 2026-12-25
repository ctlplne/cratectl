// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	gitLFSMedia         = "application/vnd.git-lfs+json"
	gitLFSGrantScope    = "git-lfs-transfer"
	gitLFSGrantLifetime = 5 * time.Minute
	gitLFSBatchBytes    = 1 << 20
	gitLFSBatchObjects  = 100
	gitLFSUploadTimeout = 30 * time.Minute
)

// gitLFSProtocolResponse marks a Git LFS request, whose errors are JSON
// objects with a message, as the Git LFS API specifies.
type gitLFSProtocolResponse struct{ http.ResponseWriter }

func (w gitLFSProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w gitLFSProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

type gitLFSObject struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

type gitLFSAction struct {
	Href      string `json:"href"`
	ExpiresIn int    `json:"expires_in"`
}

type gitLFSObjectError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type gitLFSResult struct {
	OID           string                  `json:"oid"`
	Size          int64                   `json:"size"`
	Authenticated bool                    `json:"authenticated,omitempty"`
	Actions       map[string]gitLFSAction `json:"actions,omitempty"`
	Error         *gitLFSObjectError      `json:"error,omitempty"`
}

// gitLFS serves the Git LFS batch API for hosted repositories, proxies and
// ordered groups. Git hosting stays elsewhere: clients point
// lfs.url at /lfs/REPOSITORY. Transfers use the basic adapter through
// short-lived grants sealed to the credential, repository, object and
// operation, and re-authorized on redemption.
func (s *Server) gitLFS(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" && repo.Mode != "proxy" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if p == "locks" || strings.HasPrefix(p, "locks/") {
		s.gitLFSLocks(w, r, i, repo, p)
		return
	}
	switch p {
	case "objects/batch":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method_not_allowed", "Request transfers with POST objects/batch.")
			return
		}
		s.gitLFSBatch(w, r, i, repo)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func gitLFSAccepts(r *http.Request) bool {
	values := r.Header.Values("Accept")
	if len(values) == 0 {
		return true
	}
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			media, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err == nil && (media == gitLFSMedia || media == "application/json" || media == "*/*") {
				return true
			}
		}
	}
	return false
}

func (s *Server) gitLFSBatch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	if !gitLFSAccepts(r) {
		fail(w, 406, "not_acceptable", "Accept "+gitLFSMedia+".")
		return
	}
	var request struct {
		Operation string         `json:"operation"`
		Transfers []string       `json:"transfers"`
		Objects   []gitLFSObject `json:"objects"`
		HashAlgo  string         `json:"hash_algo"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, gitLFSBatchBytes))
	if err != nil {
		fail(w, 413, "git_lfs_batch_budget", "Send at most "+strconv.Itoa(gitLFSBatchObjects)+" objects in a batch request of at most 1 MiB.")
		return
	}
	if json.Unmarshal(body, &request) != nil || request.Operation != "download" && request.Operation != "upload" {
		fail(w, 422, "invalid_git_lfs_batch", "Send a batch request with operation download or upload and its objects.")
		return
	}
	if request.HashAlgo != "" && request.HashAlgo != "sha256" {
		fail(w, 409, "git_lfs_hash_algo", "This server stores SHA-256 object IDs only.")
		return
	}
	if len(request.Transfers) > 0 && !slices.Contains(request.Transfers, "basic") {
		fail(w, 422, "git_lfs_transfer", "Offer the basic transfer adapter.")
		return
	}
	if len(request.Objects) == 0 || len(request.Objects) > gitLFSBatchObjects {
		fail(w, 413, "git_lfs_batch_budget", "Send 1 to "+strconv.Itoa(gitLFSBatchObjects)+" objects in a batch request.")
		return
	}
	ctx := r.Context()
	if request.Operation == "upload" && repo.Mode != "hosted" {
		fail(w, 405, "read_only_repository", "Git LFS proxies and groups are read-only. Push objects to a hosted repository.")
		return
	}
	if request.Operation == "upload" && repo.Settings.Replication != nil {
		fail(w, 405, "read_only_replica", "A replica takes content only from its replication source; push objects to the source repository.")
		return
	}
	if request.Operation == "upload" {
		// Uploads are writes: the batch POST is admitted as a read, so the
		// write gate applies here and again when an upload grant is redeemed.
		if !i.CanWrite() {
			fail(w, 403, "forbidden", "A repository writer or administrator token is required to upload objects.")
			return
		}
		if err := s.DB.AuthorizeWrite(ctx, i, repo.Name); err != nil {
			respondErr(w, err)
			return
		}
	}
	results := make([]gitLFSResult, 0, len(request.Objects))
	for _, object := range request.Objects {
		result := gitLFSResult{OID: object.OID, Size: object.Size}
		if !store.ValidGitLFSOID(object.OID) || object.Size < 1 {
			result.Error = &gitLFSObjectError{Code: 422, Message: "Use a lowercase SHA-256 object ID and a positive size."}
			results = append(results, result)
			continue
		}
		var actions map[string]gitLFSAction
		if request.Operation == "download" && repo.Mode == "proxy" {
			actions, result.Error, err = s.gitLFSProxyDownloadActions(ctx, i, repo, object)
		} else if request.Operation == "download" {
			actions, result.Error, err = s.gitLFSDownloadActions(ctx, i, repo, object)
		} else {
			actions, result.Error, err = s.gitLFSUploadActions(ctx, i, repo, object)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		if len(actions) > 0 {
			result.Actions, result.Authenticated = actions, true
		}
		results = append(results, result)
	}
	encoded, err := json.Marshal(map[string]any{"transfer": "basic", "objects": results, "hash_algo": "sha256"}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", gitLFSMedia)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

// gitLFSObjectState resolves an object through the shared read path, which
// applies review, denial and lifecycle, and re-checks policy as a download
// would. A policy refusal is a per-object error, not a batch failure.
func (s *Server) gitLFSObjectState(ctx context.Context, i store.Identity, repo store.Repository, object gitLFSObject) (store.Artifact, *gitLFSObjectError, error) {
	var artifact store.Artifact
	var err error
	if repo.Mode == "group" {
		var selected store.GitLFSSelection
		selected, err = s.DB.GitLFSGroupSelect(ctx, i, repo.Name, object.OID, repo.SourceRevision, nil, nil)
		if err == nil && selected.Fetch && selected.Artifact.Digest == "" {
			// Leave a cold proxy for transfer. A batch never contacts the remote.
			return store.Artifact{}, nil, nil
		}
		artifact = selected.Artifact
	} else {
		var resolved resolvedArtifact
		resolved, err = s.resolve(ctx, i, repo, store.GitLFSObjectPath(object.OID), false)
		if err == nil {
			artifact, err = s.guardResolved(ctx, i, resolved)
		}
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return store.Artifact{}, &gitLFSObjectError{Code: 404, Message: "Object does not exist."}, nil
	case errors.Is(err, store.ErrDenied):
		return store.Artifact{}, &gitLFSObjectError{Code: 403, Message: "Object is not available under this repository's policy."}, nil
	case errors.Is(err, store.ErrDeleted):
		return store.Artifact{}, &gitLFSObjectError{Code: 410, Message: "Object was deleted; a writer must restore it through lifecycle."}, nil
	case err != nil:
		return store.Artifact{}, nil, err
	}
	if artifact.Digest != object.OID {
		return store.Artifact{}, &gitLFSObjectError{Code: 404, Message: "Object does not exist."}, nil
	}
	return artifact, nil, nil
}

func (s *Server) gitLFSDownloadActions(ctx context.Context, i store.Identity, repo store.Repository, object gitLFSObject) (map[string]gitLFSAction, *gitLFSObjectError, error) {
	artifact, objectError, err := s.gitLFSObjectState(ctx, i, repo, object)
	if objectError != nil || err != nil {
		return nil, objectError, err
	}
	if artifact.Digest != "" && artifact.Size != object.Size {
		return nil, &gitLFSObjectError{Code: 422, Message: "The stored object has a different size."}, nil
	}
	href, err := s.gitLFSGrant(i, repo, object, "download")
	if err != nil {
		return nil, nil, err
	}
	return map[string]gitLFSAction{"download": {Href: href, ExpiresIn: int(gitLFSGrantLifetime / time.Second)}}, nil, nil
}

// gitLFSUploadActions omits actions for an object the repository already
// holds, so the client skips it. Otherwise it offers upload and verify.
func (s *Server) gitLFSUploadActions(ctx context.Context, i store.Identity, repo store.Repository, object gitLFSObject) (map[string]gitLFSAction, *gitLFSObjectError, error) {
	existing, err := s.DB.ArtifactForPublication(ctx, i, repo.Name, store.GitLFSObjectPath(object.OID))
	switch {
	case err == nil && existing.Size == object.Size:
		return nil, nil, nil
	case err == nil:
		return nil, &gitLFSObjectError{Code: 422, Message: "The stored object has a different size."}, nil
	case errors.Is(err, store.ErrDenied):
		return nil, &gitLFSObjectError{Code: 403, Message: "Object is not accepted under this repository's policy."}, nil
	case errors.Is(err, store.ErrDeleted):
		return nil, &gitLFSObjectError{Code: 410, Message: "Object was deleted; restore it through lifecycle rather than uploading it again."}, nil
	case !errors.Is(err, store.ErrNotFound):
		return nil, nil, err
	}
	upload, err1 := s.gitLFSGrant(i, repo, object, "upload")
	verify, err2 := s.gitLFSGrant(i, repo, object, "verify")
	if err := errors.Join(err1, err2); err != nil {
		return nil, nil, err
	}
	lifetime := int(gitLFSGrantLifetime / time.Second)
	return map[string]gitLFSAction{"upload": {Href: upload, ExpiresIn: lifetime}, "verify": {Href: verify, ExpiresIn: lifetime}}, nil, nil
}

var errGitLFSGrant = errors.New("git lfs grants are unavailable")

func (s *Server) gitLFSGrant(i store.Identity, repo store.Repository, object gitLFSObject, operation string) (string, error) {
	token, err := s.PaginationKey.SealGrant(gitLFSGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, object.OID,
		strconv.FormatInt(object.Size, 10), operation, strconv.FormatInt(repo.SourceRevision, 10)}, time.Now().Add(gitLFSGrantLifetime))
	if err != nil {
		return "", errors.Join(errGitLFSGrant, err)
	}
	return s.url("/lfs/_grant/" + token + "/" + operation), nil
}

// serveGitLFSGrant redeems a transfer grant. The grant carries no authority
// of its own: the sealed credential is authenticated again, and the
// repository, object and policy are read as they are now.
func (s *Server) serveGitLFSGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, operation, _ := strings.Cut(rest, "/")
	method := map[string]string{"download": http.MethodGet, "upload": http.MethodPut, "verify": http.MethodPost}[operation]
	if method == "" || r.Method != method && !(method == http.MethodGet && r.Method == http.MethodHead) {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	fields, err := s.PaginationKey.OpenGrant(gitLFSGrantScope, token, time.Now())
	if err != nil || len(fields) != 9 || fields[7] != operation {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	size, err := strconv.ParseInt(fields[6], 10, 64)
	if err != nil {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3]}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	object := gitLFSObject{OID: fields[5], Size: size}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err == nil && (repo.Format != store.GitLFSFormat || repo.Mode != "hosted" && (repo.Mode != "proxy" && repo.Mode != "group" || operation != "download")) {
		err = store.ErrNotFound
	}
	if err == nil && fields[8] != strconv.FormatInt(repo.SourceRevision, 10) {
		err = store.ErrSourceChanged
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	switch operation {
	case "download":
		// A proxy fills an uncached object from the remote here, asking for
		// the size the grant was issued for.
		ctx := context.WithValue(r.Context(), gitLFSFillSize{}, object.Size)
		resolved, err := s.resolve(ctx, i, repo, store.GitLFSObjectPath(object.OID), false)
		if err == nil && (resolved.artifact.Digest != object.OID || resolved.artifact.Size != object.Size) {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		s.serveResolvedArtifact(w, r, i, resolved)
	case "upload":
		s.gitLFSUpload(w, r, i, repo, object)
	case "verify":
		s.gitLFSVerify(w, r, i, repo, object)
	}
}

// gitLFSUpload stages and syncs the body under its declared object ID and
// size, so bytes that do not hash to the ID never commit, then records the
// object through the mutation journal.
func (s *Server) gitLFSUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, object gitLFSObject) {
	if !i.CanWrite() {
		respondErr(w, store.ErrDenied)
		return
	}
	if err := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); err != nil {
		respondErr(w, err)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != object.Size {
		fail(w, 422, "git_lfs_size_mismatch", "Upload exactly the object's declared size.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), gitLFSUploadTimeout)
	defer cancel()
	staged, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, object.Size), object.OID, object.Size)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLength):
		fail(w, 422, "git_lfs_size_mismatch", "Upload exactly the object's declared size.")
		return
	case errors.Is(err, blob.ErrDigest):
		fail(w, 422, "git_lfs_oid_mismatch", "The uploaded bytes do not hash to the object ID.")
		return
	case errors.Is(err, blob.ErrLimit):
		fail(w, 413, "git_lfs_object_budget", "Reduce the object within the configured upload limit.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishGitLFSObject(ctx, i, repo.Name, store.Artifact{Path: store.GitLFSObjectPath(object.OID), Digest: staged.Digest,
		Size: staged.Size, MediaType: store.GitLFSMedia}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// gitLFSVerify confirms that the uploaded object committed with its size.
func (s *Server) gitLFSVerify(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, object gitLFSObject) {
	var claimed gitLFSObject
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || json.Unmarshal(body, &claimed) != nil || claimed != object {
		fail(w, 422, "invalid_git_lfs_verify", "Verify the object this action was issued for.")
		return
	}
	existing, err := s.DB.ArtifactForPublication(r.Context(), i, repo.Name, store.GitLFSObjectPath(object.OID))
	if err == nil && (existing.Digest != object.OID || existing.Size != object.Size) {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", gitLFSMedia)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "{}")
}
