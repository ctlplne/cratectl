// SPDX-License-Identifier: BUSL-1.1

// Package scim implements the SCIM 2.0 (RFC 7643, RFC 7644) resource model
// cratectl accepts for provisioning its own accounts: User and Group
// resources, their schemas, filters, attribute selection and PATCH. It holds
// no state and performs no I/O.
package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	UserSchema   = "urn:ietf:params:scim:schemas:core:2.0:User"
	GroupSchema  = "urn:ietf:params:scim:schemas:core:2.0:Group"
	ListSchema   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	ErrorSchema  = "urn:ietf:params:scim:api:messages:2.0:Error"
	PatchSchema  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	MaxDocument  = 64 << 10
	MaxMembers   = 10000
	MaxValueSize = 1024
)

// Error is a SCIM protocol error with its HTTP status and scimType.
type Error struct {
	Status int
	Type   string
	Detail string
}

func (e *Error) Error() string { return e.Detail }

func invalid(kind, format string, args ...any) error {
	return &Error{Status: 400, Type: kind, Detail: fmt.Sprintf(format, args...)}
}

// Attribute describes one schema attribute.
type Attribute struct {
	Name          string      `json:"name"`
	Type          string      `json:"type"`
	MultiValued   bool        `json:"multiValued"`
	Description   string      `json:"description"`
	Required      bool        `json:"required"`
	CaseExact     bool        `json:"caseExact"`
	Mutability    string      `json:"mutability"`
	Returned      string      `json:"returned"`
	Uniqueness    string      `json:"uniqueness"`
	SubAttributes []Attribute `json:"subAttributes,omitempty"`
	ReferenceType []string    `json:"referenceTypes,omitempty"`
}

// Kind is a resource type: its endpoint, schema and attributes.
type Kind struct {
	Name, Endpoint, Schema, Description string
	Attributes                          []Attribute
	// Key is the unique, case-insensitive naming attribute.
	Key string
}

func sub(name, kind, mutability, description string) Attribute {
	return Attribute{Name: name, Type: kind, Mutability: mutability, Returned: "default", Uniqueness: "none", Description: description}
}

func reference(types ...string) Attribute {
	a := sub("$ref", "reference", "immutable", "The URI of the referenced resource.")
	a.ReferenceType = types
	return a
}

// User is the provisioned cratectl account.
var User = Kind{Name: "User", Endpoint: "/Users", Schema: UserSchema, Description: "A cratectl account", Key: "userName",
	Attributes: []Attribute{
		{Name: "userName", Type: "string", Required: true, Mutability: "readWrite", Returned: "always", Uniqueness: "server",
			Description: "Unique account name; an account whose name is a valid cratectl actor can hold cratectl credentials."},
		sub("displayName", "string", "readWrite", "The account's display name."),
		sub("active", "boolean", "readWrite", "Whether the account may hold active credentials."),
		{Name: "groups", Type: "complex", MultiValued: true, Mutability: "readOnly", Returned: "default", Uniqueness: "none",
			Description: "Groups the account belongs to.", SubAttributes: []Attribute{
				sub("value", "string", "readOnly", "The group id."), reference("Group"), sub("display", "string", "readOnly", "The group name.")}},
	}}

// Group maps accounts to cratectl roles through administrator role mappings.
var Group = Kind{Name: "Group", Endpoint: "/Groups", Schema: GroupSchema, Description: "A group of cratectl accounts", Key: "displayName",
	Attributes: []Attribute{
		{Name: "displayName", Type: "string", Required: true, Mutability: "readWrite", Returned: "always", Uniqueness: "server",
			Description: "Unique group name; administrators map group names to cratectl roles."},
		{Name: "members", Type: "complex", MultiValued: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none",
			Description: "Member accounts.", SubAttributes: []Attribute{
				sub("value", "string", "immutable", "The member account id."), reference("User"), sub("display", "string", "readOnly", "The member name."),
				sub("type", "string", "immutable", "User.")}},
	}}

// Kinds are the resource types in endpoint order.
var Kinds = []Kind{User, Group}

func (k Kind) attribute(name string) (Attribute, bool) {
	for _, a := range k.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return Attribute{}, false
}

// Common attributes every resource carries.
var common = []string{"id", "externalId", "meta", "schemas"}

// Document is a resource's writable attributes and externalId.
type Document map[string]any

// Parse validates a client-supplied resource body (POST or PUT) and returns
// its writable attributes; readOnly and unknown attributes are dropped as
// RFC 7643 requires servers to ignore readOnly values.
func (k Kind) Parse(raw []byte) (Document, error) {
	if len(raw) > MaxDocument {
		return nil, &Error{Status: 413, Detail: "the resource is too large"}
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, invalid("invalidSyntax", "the request body is not a JSON object")
	}
	out := Document{}
	for name, value := range in {
		if strings.EqualFold(name, "externalId") {
			s, ok := value.(string)
			if !ok || len(s) > MaxValueSize {
				return nil, invalid("invalidValue", "externalId must be a string")
			}
			out["externalId"] = s
			continue
		}
		a, ok := k.attribute(name)
		if !ok || a.Mutability == "readOnly" || value == nil {
			continue
		}
		v, err := normalize(a, value)
		if err != nil {
			return nil, err
		}
		out[a.Name] = v
	}
	if err := k.Check(out); err != nil {
		return nil, err
	}
	return out, nil
}

// Check enforces required attributes and size bounds.
func (k Kind) Check(d Document) error {
	for _, a := range k.Attributes {
		if a.Required {
			s, _ := d[a.Name].(string)
			if strings.TrimSpace(s) == "" {
				return invalid("invalidValue", "%s is required", a.Name)
			}
		}
	}
	if members, ok := d["members"].([]any); ok && len(members) > MaxMembers {
		return invalid("tooMany", "a group has at most %d members", MaxMembers)
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > MaxDocument {
		return &Error{Status: 413, Detail: "the resource is too large"}
	}
	return nil
}

func normalize(a Attribute, value any) (any, error) {
	if a.MultiValued {
		list, ok := value.([]any)
		if !ok {
			list = []any{value}
		}
		out := make([]any, 0, len(list))
		seen := map[string]bool{}
		for _, item := range list {
			v, err := normalizeOne(a, item)
			if err != nil {
				return nil, err
			}
			if m, ok := v.(map[string]any); ok {
				if key, _ := m["value"].(string); key != "" {
					if seen[key] {
						continue
					}
					seen[key] = true
				}
			}
			out = append(out, v)
		}
		return out, nil
	}
	return normalizeOne(a, value)
}

func normalizeOne(a Attribute, value any) (any, error) {
	switch a.Type {
	case "string", "reference":
		s, ok := value.(string)
		if !ok || len(s) > MaxValueSize {
			return nil, invalid("invalidValue", "%s must be a string of at most %d bytes", a.Name, MaxValueSize)
		}
		return s, nil
	case "boolean":
		switch v := value.(type) {
		case bool:
			return v, nil
		case string:
			// Some identity providers send "True"/"False" in PATCH values.
			if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
				return strings.EqualFold(v, "true"), nil
			}
		}
		return nil, invalid("invalidValue", "%s must be a boolean", a.Name)
	case "complex":
		m, ok := value.(map[string]any)
		if !ok {
			return nil, invalid("invalidValue", "%s must be an object", a.Name)
		}
		out := map[string]any{}
		for name, v := range m {
			var found *Attribute
			for i := range a.SubAttributes {
				if strings.EqualFold(a.SubAttributes[i].Name, name) {
					found = &a.SubAttributes[i]
				}
			}
			if found == nil || v == nil {
				continue
			}
			n, err := normalizeOne(*found, v)
			if err != nil {
				return nil, err
			}
			out[found.Name] = n
		}
		if s, _ := out["value"].(string); s == "" {
			return nil, invalid("invalidValue", "%s needs a value", a.Name)
		}
		return out, nil
	}
	return nil, invalid("invalidValue", "%s has an unsupported type", a.Name)
}

// Operation is one PatchOp operation.
type Operation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// ParsePatch validates a PatchOp request body. A body that names no schema
// is read as a PatchOp message, as Authentik sends its attribute changes
// (ADR 0220); one that names schemas must name PatchSchema.
func ParsePatch(raw []byte) ([]Operation, error) {
	if len(raw) > MaxDocument {
		return nil, &Error{Status: 413, Detail: "the patch is too large"}
	}
	var in struct {
		Schemas    []string    `json:"schemas"`
		Operations []Operation `json:"Operations"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, invalid("invalidSyntax", "the patch is not a PatchOp message")
	}
	if len(in.Schemas) > 0 && !contains(in.Schemas, PatchSchema) || len(in.Operations) == 0 || len(in.Operations) > 1000 {
		return nil, invalid("invalidSyntax", "a PatchOp message names its schema and carries 1-1000 operations")
	}
	for i := range in.Operations {
		in.Operations[i].Op = strings.ToLower(in.Operations[i].Op)
		switch in.Operations[i].Op {
		case "add", "replace":
			if in.Operations[i].Value == nil {
				return nil, invalid("invalidValue", "%s needs a value", in.Operations[i].Op)
			}
		case "remove":
			if in.Operations[i].Path == "" {
				return nil, invalid("noTarget", "remove needs a path")
			}
		default:
			return nil, invalid("invalidSyntax", "unknown operation %q", in.Operations[i].Op)
		}
	}
	return in.Operations, nil
}

// path is attr, attr.sub, attr[filter] or attr[filter].sub.
type path struct {
	attr   Attribute
	filter *Filter
	sub    string
}

func (k Kind) parsePath(p string) (path, error) {
	p = strings.TrimSpace(p)
	if i := strings.Index(p, ":"); i >= 0 && strings.HasPrefix(strings.ToLower(p), strings.ToLower(k.Schema)+":") {
		p = p[len(k.Schema)+1:]
	}
	var out path
	name := p
	if i := strings.IndexByte(p, '['); i >= 0 {
		j := strings.LastIndexByte(p, ']')
		if j < i {
			return out, invalid("invalidPath", "unbalanced filter in %q", p)
		}
		f, err := ParseFilter(p[i+1 : j])
		if err != nil {
			return out, invalid("invalidPath", "%v", err)
		}
		out.filter = &f
		name = p[:i]
		rest := p[j+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ".") {
				return out, invalid("invalidPath", "invalid path %q", p)
			}
			out.sub = rest[1:]
		}
	} else if i := strings.IndexByte(p, '.'); i >= 0 {
		name, out.sub = p[:i], p[i+1:]
	}
	if strings.EqualFold(name, "externalId") {
		out.attr = Attribute{Name: "externalId", Type: "string", Mutability: "readWrite"}
	} else {
		a, ok := k.attribute(name)
		if !ok {
			return out, invalid("invalidPath", "unknown attribute %q", name)
		}
		out.attr = a
	}
	if out.attr.Mutability == "readOnly" {
		return out, invalid("mutability", "%s is read-only", out.attr.Name)
	}
	if out.filter != nil && !out.attr.MultiValued {
		return out, invalid("invalidPath", "%s is not multi-valued", out.attr.Name)
	}
	if out.sub != "" {
		found := false
		for _, s := range out.attr.SubAttributes {
			if strings.EqualFold(s.Name, out.sub) {
				out.sub, found = s.Name, true
			}
		}
		if !found {
			return out, invalid("invalidPath", "unknown sub-attribute %q", out.sub)
		}
	}
	return out, nil
}

// Apply applies PATCH operations to a copy of the document.
func (k Kind) Apply(d Document, ops []Operation) (Document, error) {
	out := Document{}
	for key, value := range d {
		out[key] = value
	}
	for _, op := range ops {
		if op.Path == "" {
			m, ok := op.Value.(map[string]any)
			if !ok {
				return nil, invalid("invalidValue", "a patch without a path needs an object value")
			}
			keys := make([]string, 0, len(m))
			for key := range m {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if strings.EqualFold(key, "schemas") || strings.EqualFold(key, "id") || strings.EqualFold(key, "meta") {
					continue
				}
				if err := k.applyPath(out, op.Op, key, m[key]); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := k.applyPath(out, op.Op, op.Path, op.Value); err != nil {
			return nil, err
		}
	}
	if err := k.Check(out); err != nil {
		return nil, err
	}
	return out, nil
}

func (k Kind) applyPath(d Document, op, raw string, value any) error {
	p, err := k.parsePath(raw)
	if err != nil {
		return err
	}
	name := p.attr.Name
	if p.attr.Required && op == "remove" && p.sub == "" && p.filter == nil {
		return invalid("mutability", "%s is required", name)
	}
	if !p.attr.MultiValued {
		if p.sub != "" {
			return invalid("invalidPath", "%s has no sub-attributes", name)
		}
		if op == "remove" {
			delete(d, name)
			return nil
		}
		v, err := normalize(p.attr, value)
		if err != nil {
			return err
		}
		d[name] = v
		return nil
	}
	current, _ := d[name].([]any)
	if p.filter == nil && p.sub == "" {
		switch op {
		case "remove":
			delete(d, name)
			return nil
		case "replace":
			v, err := normalize(p.attr, value)
			if err != nil {
				return err
			}
			d[name] = v
			return nil
		}
		v, err := normalize(p.attr, value)
		if err != nil {
			return err
		}
		merged, err := normalize(p.attr, append(append([]any{}, current...), v.([]any)...))
		if err != nil {
			return err
		}
		d[name] = merged
		return nil
	}
	if p.filter == nil {
		return invalid("invalidPath", "select %s values with a filter to change %s", name, p.sub)
	}
	matched := false
	kept := make([]any, 0, len(current))
	for _, item := range current {
		m, _ := item.(map[string]any)
		if !p.filter.matchValue(m) {
			kept = append(kept, item)
			continue
		}
		matched = true
		switch {
		case op == "remove" && p.sub == "":
			continue
		case op == "remove":
			c := copyMap(m)
			delete(c, p.sub)
			if p.sub == "value" {
				continue
			}
			kept = append(kept, c)
		default:
			c := copyMap(m)
			if p.sub == "" {
				v, err := normalizeOne(p.attr, value)
				if err != nil {
					return err
				}
				c = v.(map[string]any)
			} else {
				c[p.sub] = value
				v, err := normalizeOne(p.attr, c)
				if err != nil {
					return err
				}
				c = v.(map[string]any)
			}
			kept = append(kept, c)
		}
	}
	if !matched {
		if op == "remove" {
			return nil
		}
		return invalid("noTarget", "no %s value matches the filter", name)
	}
	if len(kept) == 0 {
		delete(d, name)
		return nil
	}
	v, err := normalize(p.attr, kept)
	if err != nil {
		return err
	}
	d[name] = v
	return nil
}

func copyMap(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for key, value := range m {
		c[key] = value
	}
	return c
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// Filter is a single attribute comparison: attr op "value", or attr pr.
type Filter struct {
	Attr, Op, Value string
}

// ParseFilter accepts eq, ne, co, sw, ew and pr on one attribute; anything
// else is an invalidFilter error rather than an unfiltered result.
func ParseFilter(s string) (Filter, error) {
	s = strings.TrimSpace(s)
	if len(s) > 1024 {
		return Filter{}, errors.New("the filter is too long")
	}
	fields := strings.SplitN(s, " ", 3)
	if len(fields) == 2 && strings.EqualFold(fields[1], "pr") {
		return Filter{Attr: fields[0], Op: "pr"}, nil
	}
	if len(fields) != 3 {
		return Filter{}, fmt.Errorf("unsupported filter %q", s)
	}
	op := strings.ToLower(fields[1])
	switch op {
	case "eq", "ne", "co", "sw", "ew":
	default:
		return Filter{}, fmt.Errorf("unsupported filter operator %q", fields[1])
	}
	var value any
	if err := json.Unmarshal([]byte(fields[2]), &value); err != nil {
		return Filter{}, fmt.Errorf("the filter value must be a JSON literal")
	}
	f := Filter{Attr: fields[0], Op: op}
	switch v := value.(type) {
	case string:
		f.Value = v
	case bool:
		f.Value = fmt.Sprint(v)
	default:
		return Filter{}, fmt.Errorf("the filter value must be a string or boolean")
	}
	if strings.ContainsAny(f.Attr, " ()[]") || f.Attr == "" {
		return Filter{}, fmt.Errorf("unsupported filter attribute %q", f.Attr)
	}
	return f, nil
}

func compare(op, got, want string, exact bool) bool {
	if !exact {
		got, want = strings.ToLower(got), strings.ToLower(want)
	}
	switch op {
	case "eq":
		return got == want
	case "ne":
		return got != want
	case "co":
		return strings.Contains(got, want)
	case "sw":
		return strings.HasPrefix(got, want)
	case "ew":
		return strings.HasSuffix(got, want)
	}
	return false
}

func (f Filter) matchValue(m map[string]any) bool {
	for key, value := range m {
		if strings.EqualFold(key, f.Attr) {
			if f.Op == "pr" {
				return value != nil
			}
			return compare(f.Op, fmt.Sprint(value), f.Value, false)
		}
	}
	return f.Op == "ne"
}

// Match reports whether a rendered resource satisfies the filter. Attribute
// paths may name one sub-attribute (members.value, meta.lastModified).
func (f Filter) Match(resource map[string]any) bool {
	attr := f.Attr
	if i := strings.LastIndex(attr, ":"); i >= 0 {
		attr = attr[i+1:]
	}
	head, rest, _ := strings.Cut(attr, ".")
	var value any
	for key, v := range resource {
		if strings.EqualFold(key, head) {
			value = v
		}
	}
	values := []any{value}
	if list, ok := value.([]any); ok {
		values = list
	}
	for _, v := range values {
		if rest != "" {
			m, _ := v.(map[string]any)
			v = nil
			for key, inner := range m {
				if strings.EqualFold(key, rest) {
					v = inner
				}
			}
		}
		if v == nil {
			continue
		}
		if f.Op == "pr" {
			return true
		}
		exact := strings.EqualFold(head, "id")
		if compare(f.Op, fmt.Sprint(v), f.Value, exact) {
			return true
		}
	}
	return f.Op == "ne" && value == nil
}

// Project applies attributes/excludedAttributes selection; id, schemas and
// attributes returned "always" stay.
func (k Kind) Project(resource map[string]any, attributes, excluded string) map[string]any {
	keep := func(name string) bool { return true }
	always := map[string]bool{"id": true, "schemas": true}
	for _, a := range k.Attributes {
		if a.Returned == "always" {
			always[strings.ToLower(a.Name)] = true
		}
	}
	split := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if i := strings.LastIndex(part, ":"); i >= 0 {
				part = part[i+1:]
			}
			head, _, _ := strings.Cut(part, ".")
			if head != "" {
				out[strings.ToLower(head)] = true
			}
		}
		return out
	}
	if attributes != "" {
		wanted := split(attributes)
		keep = func(name string) bool { return always[strings.ToLower(name)] || wanted[strings.ToLower(name)] }
	} else if excluded != "" {
		dropped := split(excluded)
		keep = func(name string) bool { return always[strings.ToLower(name)] || !dropped[strings.ToLower(name)] }
	}
	out := map[string]any{}
	for key, value := range resource {
		if keep(key) {
			out[key] = value
		}
	}
	return out
}

// CommonAttributes lists the attributes every resource carries.
func CommonAttributes() []string { return append([]string{}, common...) }
