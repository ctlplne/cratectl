// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/scim"
	"ctlplne.dev/cratectl/internal/store"
)

const scimMedia = "application/scim+json"

func scimWrite(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimMedia)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func scimFail(w http.ResponseWriter, status int, kind, detail string) {
	body := map[string]any{"schemas": []string{scim.ErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
	if kind != "" {
		body["scimType"] = kind
	}
	scimWrite(w, status, body)
}

func scimRespondErr(w http.ResponseWriter, err error) {
	var se *scim.Error
	switch {
	case errors.As(err, &se):
		scimFail(w, se.Status, se.Type, se.Detail)
	case errors.Is(err, store.ErrNotFound):
		scimFail(w, 404, "", "No such resource.")
	case errors.Is(err, store.ErrDenied):
		scimFail(w, 403, "", "SCIM provisioning requires an administrator credential.")
	default:
		scimFail(w, 500, "", "The request could not be completed.")
	}
}

func scimBase(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/scim/v2"
}

func scimTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func scimRender(r store.SCIMResource, base string) map[string]any {
	k := scim.User
	if r.Kind == "Group" {
		k = scim.Group
	}
	out := map[string]any{"schemas": []string{k.Schema}, "id": r.ID}
	for key, value := range r.Document {
		out[key] = value
	}
	if r.Kind == "User" {
		groups := make([]any, 0, len(r.Groups))
		for _, g := range r.Groups {
			groups = append(groups, map[string]any{"value": g.ID, "$ref": base + "/Groups/" + g.ID, "display": g.Name})
		}
		if len(groups) > 0 {
			out["groups"] = groups
		}
	} else if members, ok := out["members"].([]any); ok {
		rendered := make([]any, 0, len(members))
		for _, m := range members {
			mm, _ := m.(map[string]any)
			id, _ := mm["value"].(string)
			entry := map[string]any{"value": id, "$ref": base + "/Users/" + id}
			if kind, ok := mm["type"].(string); ok {
				entry["type"] = kind
			}
			rendered = append(rendered, entry)
		}
		out["members"] = rendered
	}
	out["meta"] = map[string]any{"resourceType": r.Kind, "created": scimTime(r.Created), "lastModified": scimTime(r.Updated),
		"location": base + k.Endpoint + "/" + r.ID, "version": `W/"` + strconv.FormatInt(r.Revision, 10) + `"`}
	return out
}

func scimSchemaDocument(k scim.Kind, base string) map[string]any {
	return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"}, "id": k.Schema, "name": k.Name,
		"description": k.Description, "attributes": k.Attributes,
		"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + k.Schema}}
}

func scimResourceType(k scim.Kind, base string) map[string]any {
	return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": k.Name, "name": k.Name,
		"endpoint": k.Endpoint, "description": k.Description, "schema": k.Schema,
		"meta": map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + k.Name}}
}

func scimList(resources []any) map[string]any {
	return map[string]any{"schemas": []string{scim.ListSchema}, "totalResults": len(resources), "itemsPerPage": len(resources), "startIndex": 1, "Resources": resources}
}

// serveSCIM implements SCIM 2.0 provisioning of cratectl accounts and groups
// (ADR 0123) for an administrator or provisioning credential of the tenant.
func (s *Server) serveSCIM(w http.ResponseWriter, r *http.Request, i store.Identity, rest string) {
	if i.Role != "admin" && i.Role != "provisioner" {
		scimFail(w, 403, "", "SCIM provisioning requires an administrator or provisioning credential.")
		return
	}
	base := scimBase(r)
	rest = strings.TrimSuffix(rest, "/")
	segments := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case rest == "/ServiceProviderConfig" && r.Method == http.MethodGet:
		scimWrite(w, 200, map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"documentationUri": "https://ctlplne.dev/cratectl/docs/operator/scim", "patch": map[string]any{"supported": true},
			"bulk":   map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter": map[string]any{"supported": true, "maxResults": 1000}, "changePassword": map[string]any{"supported": false},
			"sort": map[string]any{"supported": false}, "etag": map[string]any{"supported": false},
			"authenticationSchemes": []any{map[string]any{"type": "oauthbearertoken", "name": "cratectl service token",
				"description": "An administrator service token of the tenant, sent as a bearer token.", "primary": true}},
			"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"}})
		return
	case segments[0] == "Schemas" && r.Method == http.MethodGet:
		docs := []any{}
		for _, k := range scim.Kinds {
			if len(segments) == 1 {
				docs = append(docs, scimSchemaDocument(k, base))
			} else if len(segments) == 2 && segments[1] == k.Schema {
				scimWrite(w, 200, scimSchemaDocument(k, base))
				return
			}
		}
		if len(segments) == 1 {
			scimWrite(w, 200, scimList(docs))
			return
		}
		scimFail(w, 404, "", "No such schema.")
		return
	case segments[0] == "ResourceTypes" && r.Method == http.MethodGet:
		docs := []any{}
		for _, k := range scim.Kinds {
			if len(segments) == 1 {
				docs = append(docs, scimResourceType(k, base))
			} else if len(segments) == 2 && segments[1] == k.Name {
				scimWrite(w, 200, scimResourceType(k, base))
				return
			}
		}
		if len(segments) == 1 {
			scimWrite(w, 200, scimList(docs))
			return
		}
		scimFail(w, 404, "", "No such resource type.")
		return
	}
	if segments[len(segments)-1] == ".search" && r.Method == http.MethodPost && len(segments) <= 2 {
		kinds := scim.Kinds
		if len(segments) == 2 {
			switch segments[0] {
			case "Users":
				kinds = []scim.Kind{scim.User}
			case "Groups":
				kinds = []scim.Kind{scim.Group}
			default:
				scimFail(w, 404, "", "No such SCIM endpoint.")
				return
			}
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, scim.MaxDocument+1))
		if err != nil || len(raw) > scim.MaxDocument {
			scimFail(w, 413, "", "The request body is too large.")
			return
		}
		var search struct {
			Attributes         []string `json:"attributes"`
			ExcludedAttributes []string `json:"excludedAttributes"`
			Filter             string   `json:"filter"`
			StartIndex         *int     `json:"startIndex"`
			Count              *int     `json:"count"`
		}
		if json.Unmarshal(raw, &search) != nil {
			scimFail(w, 400, "invalidSyntax", "Send a SearchRequest message.")
			return
		}
		start, count := "", ""
		if search.StartIndex != nil {
			start = strconv.Itoa(*search.StartIndex)
		}
		if search.Count != nil {
			count = strconv.Itoa(*search.Count)
		}
		s.scimSearch(w, r, i, kinds, base, search.Filter, start, count, strings.Join(search.Attributes, ","), strings.Join(search.ExcludedAttributes, ","))
		return
	}
	if segments[0] == "ServiceProviderConfig" || segments[0] == "Schemas" || segments[0] == "ResourceTypes" {
		scimFail(w, 405, "", "Discovery endpoints answer GET only.")
		return
	}
	var k scim.Kind
	switch segments[0] {
	case "Users":
		k = scim.User
	case "Groups":
		k = scim.Group
	default:
		scimFail(w, 404, "", "No such SCIM endpoint.")
		return
	}
	if len(segments) > 2 {
		scimFail(w, 404, "", "No such SCIM endpoint.")
		return
	}
	read := func() ([]byte, bool) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, scim.MaxDocument+1))
		if err != nil || len(raw) > scim.MaxDocument {
			scimFail(w, 413, "", "The request body is too large.")
			return nil, false
		}
		return raw, true
	}
	q := r.URL.Query()
	project := func(resource map[string]any) map[string]any {
		return k.Project(resource, q.Get("attributes"), q.Get("excludedAttributes"))
	}
	if len(segments) == 1 {
		switch r.Method {
		case http.MethodGet:
			s.scimSearch(w, r, i, []scim.Kind{k}, base, q.Get("filter"), q.Get("startIndex"), q.Get("count"), q.Get("attributes"), q.Get("excludedAttributes"))
		case http.MethodPost:
			raw, ok := read()
			if !ok {
				return
			}
			d, err := k.Parse(raw)
			if err != nil {
				scimRespondErr(w, err)
				return
			}
			created, err := s.DB.SCIMCreate(r.Context(), i, k.Name, d)
			if err != nil {
				scimRespondErr(w, err)
				return
			}
			rendered := scimRender(created, base)
			w.Header().Set("Location", rendered["meta"].(map[string]any)["location"].(string))
			scimWrite(w, 201, project(rendered))
		default:
			scimFail(w, 405, "", "Use GET or POST.")
		}
		return
	}
	id := segments[1]
	switch r.Method {
	case http.MethodGet:
		res, err := s.DB.SCIMGet(r.Context(), i, k.Name, id)
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		scimWrite(w, 200, project(scimRender(res, base)))
	case http.MethodPut:
		raw, ok := read()
		if !ok {
			return
		}
		d, err := k.Parse(raw)
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		res, err := s.DB.SCIMUpdate(r.Context(), i, k.Name, id, func(scim.Document) (scim.Document, error) { return d, nil })
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		scimWrite(w, 200, project(scimRender(res, base)))
	case http.MethodPatch:
		raw, ok := read()
		if !ok {
			return
		}
		ops, err := scim.ParsePatch(raw)
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		res, err := s.DB.SCIMUpdate(r.Context(), i, k.Name, id, func(old scim.Document) (scim.Document, error) { return k.Apply(old, ops) })
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		scimWrite(w, 200, project(scimRender(res, base)))
	case http.MethodDelete:
		if err := s.DB.SCIMDelete(r.Context(), i, k.Name, id); err != nil {
			scimRespondErr(w, err)
			return
		}
		w.WriteHeader(204)
	default:
		scimFail(w, 405, "", "Use GET, PUT, PATCH or DELETE.")
	}
}

func (s *Server) scimSearch(w http.ResponseWriter, r *http.Request, i store.Identity, kinds []scim.Kind, base, filter, start, count, attributes, excluded string) {
	startIndex, size := 1, 100
	if start != "" {
		n, err := strconv.Atoi(start)
		if err != nil {
			scimFail(w, 400, "invalidValue", "startIndex must be an integer.")
			return
		}
		if n > 1 {
			startIndex = n
		}
	}
	if count != "" {
		n, err := strconv.Atoi(count)
		if err != nil {
			scimFail(w, 400, "invalidValue", "count must be an integer.")
			return
		}
		size = max(0, min(n, 1000))
	}
	var f *scim.Filter
	if filter != "" {
		parsed, err := scim.ParseFilter(filter)
		if err != nil {
			scimFail(w, 400, "invalidFilter", err.Error())
			return
		}
		f = &parsed
	}
	type match struct {
		kind     scim.Kind
		resource map[string]any
	}
	matched := []match{}
	for _, k := range kinds {
		var exact *string
		if f != nil && f.Op == "eq" && strings.EqualFold(f.Attr, k.Key) {
			exact = &f.Value
		}
		resources, err := s.DB.SCIMList(r.Context(), i, k.Name, exact)
		if err != nil {
			scimRespondErr(w, err)
			return
		}
		for _, res := range resources {
			rendered := scimRender(res, base)
			if f == nil || f.Match(rendered) {
				matched = append(matched, match{k, rendered})
			}
		}
	}
	page := []any{}
	for n := startIndex - 1; n < len(matched) && len(page) < size; n++ {
		page = append(page, matched[n].kind.Project(matched[n].resource, attributes, excluded))
	}
	scimWrite(w, 200, map[string]any{"schemas": []string{scim.ListSchema}, "totalResults": len(matched), "itemsPerPage": len(page),
		"startIndex": startIndex, "Resources": page})
}

// scimRoleManagement serves GET and PUT /api/v1/scim/roles: the group-name
// to cratectl role mappings; administrators.
func (s *Server) scimRoleManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "scim/roles" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		mappings, err := s.DB.SCIMRoleMappings(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"mappings": mappings})
	case http.MethodPut:
		var body struct {
			Mappings map[string]string `json:"mappings"`
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil || json.Unmarshal(raw, &body) != nil {
			fail(w, 400, "invalid_scim_roles", "Send {\"mappings\":{\"GROUP NAME\":\"reader|writer|admin\"}} with at most 1000 groups.")
			return true
		}
		key := r.Header.Get("Idempotency-Key")
		if len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
			fail(w, 400, "idempotency_key_required", "Supply at most a 128 character Idempotency-Key.")
			return true
		}
		res, err := s.DB.SetSCIMRoleMappings(r.Context(), i, key, crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), raw...)), body.Mappings)
		if err != nil {
			if errors.Is(err, store.ErrConflict) {
				fail(w, 400, "invalid_scim_roles", "Send {\"mappings\":{\"GROUP NAME\":\"reader|writer|admin\"}} with at most 1000 groups.")
				return true
			}
			respondErr(w, err)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.Status)
		w.Write(res.Body)
	default:
		fail(w, 405, "method_not_allowed", "Read SCIM role mappings with GET; replace them with PUT.")
	}
	return true
}
