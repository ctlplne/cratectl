// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode"
)

// reasonResponse writes an error in the form whose reason the stock clients of a
// protocol show to people (ADR 0267). From the form of the management API they
// show a status at most.
type reasonResponse struct {
	http.ResponseWriter
	tell func(w http.ResponseWriter, status int, code, action string)
}

func (w reasonResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w reasonResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

// reasonForm returns how the protocol at a path tells a reason, and nil where its
// clients show none or it has a writer of its own.
func reasonForm(path string) func(http.ResponseWriter, int, string, string) {
	protocol, rest, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch protocol {
	case "v2":
		return func(w http.ResponseWriter, status int, code, action string) {
			writeJSON(w, status, map[string]any{"errors": []map[string]string{{"code": ociErrorCode(rest, status, code), "message": action, "detail": code}}})
		}
	case "npm": // npm, pnpm and Yarn print the text of "error".
		return func(w http.ResponseWriter, status int, code, action string) {
			writeJSON(w, status, map[string]string{"error": action, "code": code})
		}
	case "maven": // Maven prints problem details (RFC 9457).
		return func(w http.ResponseWriter, status int, code, action string) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": code, "status": status, "detail": action})
		}
	case "composer": // Composer prints "warning" beside the status.
		return func(w http.ResponseWriter, status int, code, action string) {
			writeJSON(w, status, map[string]any{"warning": action, "error": map[string]string{"code": code, "action": action}})
		}
	case "conan": // The form of Conan's own servers.
		return func(w http.ResponseWriter, status int, code, action string) {
			// Conan repeats a request after every status from 500 on and then
			// says only that, so what a repeat cannot change is a refusal.
			if status == http.StatusInsufficientStorage {
				status = http.StatusForbidden
			}
			writeJSON(w, status, map[string]any{"errors": []map[string]any{{"status": status, "message": action, "code": code}}})
		}
	case "puppet": // The form of the Forge.
		return func(w http.ResponseWriter, status int, code, action string) {
			writeJSON(w, status, map[string]any{"message": action, "errors": []string{action}, "code": code})
		}
	case "chef": // The form of a Chef server, which knife prints.
		return func(w http.ResponseWriter, status int, code, action string) {
			writeJSON(w, status, map[string]any{"error": []string{action}, "code": code})
		}
	case "nuget": // dotnet and nuget.exe print the header.
		return func(w http.ResponseWriter, status int, code, action string) {
			w.Header().Set("X-NuGet-Warning", headerText(action))
			writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "action": action}})
		}
	case "vcs", "bower", "rubygems", "nix": // Git, gem and Nix print the body.
		return func(w http.ResponseWriter, status int, code, action string) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, action+" ("+code+")\n")
		}
	}
	return nil
}

// ociErrorCode is the code of the distribution specification for an error at a path
// below /v2/. The specification lets a registry add codes of capital letters.
func ociErrorCode(path string, status int, code string) string {
	switch {
	case status == http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case status == http.StatusForbidden:
		return "DENIED"
	case status == http.StatusTooManyRequests:
		return "TOOMANYREQUESTS"
	case code == "upload_mismatch":
		return "DIGEST_INVALID"
	case status == http.StatusNotFound && strings.Contains(path, "/blobs/uploads/"):
		return "BLOB_UPLOAD_UNKNOWN"
	case status == http.StatusNotFound && strings.Contains(path, "/blobs/"):
		return "BLOB_UNKNOWN"
	case status == http.StatusNotFound && strings.Contains(path, "/manifests/"):
		return "MANIFEST_UNKNOWN"
	case status == http.StatusNotFound:
		return "NAME_UNKNOWN"
	}
	named := strings.ToUpper(code)
	if named == "" || strings.Trim(named, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
		return "UNKNOWN"
	}
	return named
}

// headerText keeps a reason within what an HTTP header can carry.
func headerText(text string) string {
	text = strings.Map(func(r rune) rune {
		if r > unicode.MaxASCII || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	return text[:min(len(text), 1024)]
}
