// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/store"
)

// podTrunkPushPath is where stock pod trunk push posts a podspec when
// TRUNK_SCHEME_AND_HOST names a repository's trunk endpoint,
// https://REGISTRY/cocoapods/REPOSITORY/trunk (ADR 0207).
const podTrunkPushPath = "trunk/api/v1/pods"

const (
	podTrunkReceiptScope    = "cocoapods-trunk-receipt"
	podTrunkReceiptLifetime = time.Hour
)

// podTrunkPush publishes the JSON podspec pod trunk push sends, as a PUT of
// the version's podspec would: the version's archive must be published
// first, and the podspec must name that pod and version. It answers with a
// receipt location that pod trunk push reads without credentials, so the
// location is a sealed grant whose identity is checked again on reading.
func (s *Server) podTrunkPush(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	if repo.Mode != "hosted" {
		podTrunkFail(w, 405, "Push to a hosted CocoaPods repository; groups and proxies are read-only.")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		podTrunkFail(w, 405, "Push a podspec with pod trunk push.")
		return
	}
	if s.PaginationKey == nil {
		podTrunkFail(w, 503, "Configure the shared pagination key so pushes can be acknowledged.")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, podspec.MaxSpecBytes))
	if err != nil {
		podTrunkFail(w, 413, errPodBudget.action)
		return
	}
	var head struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &head) != nil || !podspec.ValidName(head.Name) || !podspec.ValidVersion(head.Version) {
		podTrunkFail(w, 400, "Push a JSON podspec with a valid name and version.")
		return
	}
	c := podspec.Coordinate{Name: head.Name, Version: head.Version}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.storePod(ctx, i, repo, c, "spec", c.SpecPath(), bytes.NewReader(raw), int64(len(raw))); err != nil {
		var refusal podRefusal
		if errors.As(err, &refusal) {
			podTrunkFail(w, refusal.status, refusal.action)
			return
		}
		podTrunkRespondErr(w, err)
		return
	}
	grant, err := s.PaginationKey.SealGrant(podTrunkReceiptScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, c.Name, c.Version},
		time.Now().Add(podTrunkReceiptLifetime))
	if err != nil {
		podTrunkFail(w, 503, "The pod was published, but its receipt could not be issued; read it from the repository.")
		return
	}
	w.Header().Set("Location", s.url("/cocoapods/_trunk/"+grant))
	writeJSON(w, http.StatusCreated, s.podTrunkReceipt(repo.Name, c, time.Now()))
}

// serveCocoaPodsTrunkReceipt answers a push's receipt location. The sealed
// identity reads the published podspec again, so revocation, grants,
// denial and lifecycle apply to the receipt as to the podspec.
func (s *Server) serveCocoaPodsTrunkReceipt(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		podTrunkFail(w, 405, "Read the push receipt with GET.")
		return
	}
	fields, err := s.PaginationKey.OpenGrant(podTrunkReceiptScope, token, time.Now())
	if err != nil || len(fields) != 7 || strings.Contains(token, "/") {
		podTrunkFail(w, 404, "The receipt is unknown or expired; read the pod from the repository.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3]}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	c := podspec.Coordinate{Name: fields[5], Version: fields[6]}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err == nil && (repo.Format != store.CocoaPodsFormat || repo.Mode != "hosted") {
		err = store.ErrNotFound
	}
	var resolved resolvedArtifact
	if err == nil {
		resolved, err = s.resolve(r.Context(), i, repo, c.SpecPath(), false)
	}
	if err != nil {
		podTrunkRespondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.podTrunkReceipt(repo.Name, c, resolved.artifact.Created))
}

// podTrunkReceipt is the push status pod trunk push prints: messages keyed
// by their time, and the podspec's URL.
func (s *Server) podTrunkReceipt(repo string, c podspec.Coordinate, at time.Time) map[string]any {
	return map[string]any{
		"messages": []map[string]string{{at.UTC().Format(time.RFC3339): "Pod " + c.Name + " " + c.Version + " was published to " + repo + "."}},
		"data_url": s.url("/cocoapods/" + repo + "/" + c.SpecPath()),
	}
}

// podTrunkFail answers as pod trunk push prints a refusal: a JSON object
// whose error is the message.
func podTrunkFail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// podTrunkRespondErr gives respondErr's status, headers and action in the
// form pod trunk push prints.
func podTrunkRespondErr(w http.ResponseWriter, e error) {
	answer := &podTrunkRecorder{header: http.Header{}}
	respondErr(answer, e)
	var body struct {
		Error struct {
			Code   string `json:"code"`
			Action string `json:"action"`
		} `json:"error"`
	}
	_ = json.Unmarshal(answer.body.Bytes(), &body)
	for key, values := range answer.header {
		if key != "Content-Type" && key != "Content-Length" {
			w.Header()[key] = values
		}
	}
	message := body.Error.Action
	if body.Error.Code != "" {
		message += " (" + body.Error.Code + ")"
	}
	podTrunkFail(w, answer.status, message)
}

// podTrunkRecorder keeps an answer so that it can be given again in
// another form.
type podTrunkRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *podTrunkRecorder) Header() http.Header { return r.header }

func (r *podTrunkRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *podTrunkRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}
