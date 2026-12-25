// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"mime"
	"net/http/httptest"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Each protocol has the reason of a refusal where its clients look for it, and the
// code that the guides name beside it. The management API and plain files keep
// their own form.
func TestRefusalsTakeTheFormOfTheirProtocol(t *testing.T) {
	const reason = "Check repository grants, the exact digest and current policy"
	at := func(path string, err error) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		respondErr(protocolWriter(w, path), err)
		var body map[string]any
		if media, _, _ := mime.ParseMediaType(w.Header().Get("Content-Type")); media != "text/plain" {
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(path, err, w.Body.String())
			}
		}
		return w, body
	}
	first := func(v any) map[string]any {
		if list, ok := v.([]any); ok && len(list) == 1 {
			if object, ok := list[0].(map[string]any); ok {
				return object
			}
		}
		return nil
	}
	for path, told := range map[string]func(*httptest.ResponseRecorder, map[string]any) (any, any){
		"/v2/images/app/manifests/1.0": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return first(b["errors"])["message"], first(b["errors"])["detail"]
		},
		"/npm/pkgs/words": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) { return b["error"], b["code"] },
		"/maven/jars/a/b/1/b-1.jar": func(w *httptest.ResponseRecorder, b map[string]any) (any, any) {
			if w.Header().Get("Content-Type") != "application/problem+json" || b["type"] != "about:blank" || b["status"] != 403.0 {
				t.Error("problem details", w.Header(), b)
			}
			return b["detail"], b["title"]
		},
		"/composer/php/packages.json": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return b["warning"], b["error"].(map[string]any)["code"]
		},
		"/conan/cpp/v1/ping": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return first(b["errors"])["message"], first(b["errors"])["code"]
		},
		"/puppet/forge/v3/files": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) { return b["message"], b["code"] },
		"/chef/kitchen/universe": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return b["error"].([]any)[0], b["code"]
		},
		"/nuget/feed/index.json": func(w *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return w.Header().Get("X-NuGet-Warning"), b["error"].(map[string]any)["code"]
		},
		"/api/v1/repositories": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return b["error"].(map[string]any)["action"], b["error"].(map[string]any)["code"]
		},
		"/r/files/a.txt": func(_ *httptest.ResponseRecorder, b map[string]any) (any, any) {
			return b["error"].(map[string]any)["action"], b["error"].(map[string]any)["code"]
		},
	} {
		w, body := at(path, store.ErrDenied)
		if said, code := told(w, body); w.Code != 403 || code != "policy_denied" || !strings.HasPrefix(said.(string), reason) {
			t.Error(path, w.Code, w.Header(), w.Body.String())
		}
	}
	for _, path := range []string{"/vcs/code/team/tool.git/info/refs", "/bower/web/jquery.git/info/refs", "/rubygems/gems/specs.4.8.gz", "/nix/cache/nix-cache-info"} {
		if w, _ := at(path, store.ErrDenied); w.Code != 403 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(w.Body.String(), reason) || !strings.HasSuffix(w.Body.String(), "(policy_denied)\n") {
			t.Error(path, w.Code, w.Header(), w.Body.String())
		}
	}
}

// Conan would repeat a request that has no room, and lose the reason.
func TestConanLearnsThatARepositoryIsFull(t *testing.T) {
	w := httptest.NewRecorder()
	respondErr(protocolWriter(w, "/conan/cpp/v2/conans/words/1.0/_/_/revisions/x/files/conanfile.py"), store.ErrQuotaExceeded)
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"status":403`) || !strings.Contains(w.Body.String(), "repository_quota_exceeded") {
		t.Error(w.Code, w.Body.String())
	}
}

// The codes of the distribution specification that clients act on, and capital
// letters for the others.
func TestOCIErrorCodes(t *testing.T) {
	for _, c := range []struct {
		path   string
		status int
		code   string
		want   string
	}{
		{"images/app/manifests/1.0", 404, "not_found", "MANIFEST_UNKNOWN"}, {"images/app/blobs/sha256:0", 404, "not_found", "BLOB_UNKNOWN"},
		{"images/app/blobs/uploads/x", 404, "not_found", "BLOB_UPLOAD_UNKNOWN"}, {"images/app/tags/list", 404, "not_found", "NAME_UNKNOWN"},
		{"", 401, "unauthenticated", "UNAUTHORIZED"}, {"images/app/manifests/1.0", 403, "review_required", "DENIED"}, {"x", 429, "slow_down", "TOOMANYREQUESTS"},
		{"images/app/blobs/uploads/x", 400, "upload_mismatch", "DIGEST_INVALID"}, {"images/app/blobs/uploads/x", 507, "storage_full", "STORAGE_FULL"},
		{"images/app/manifests/1.0", 405, "UNSUPPORTED", "UNSUPPORTED"}, {"x", 500, "error-1", "UNKNOWN"}, {"x", 500, "", "UNKNOWN"},
	} {
		if got := ociErrorCode(c.path, c.status, c.code); got != c.want {
			t.Error(c.path, c.status, c.code, got, "want", c.want)
		}
	}
	if got := headerText("a\r\nSet-Cookie: x\tö" + strings.Repeat("b", 2000)); strings.ContainsAny(got, "\r\n\tö") || len(got) != 1024 {
		t.Error("header", len(got), got[:30])
	}
}
