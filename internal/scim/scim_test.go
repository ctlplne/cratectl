// SPDX-License-Identifier: BUSL-1.1
package scim

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseDropsReadOnlyAndUnknownAttributes(t *testing.T) {
	d, err := User.Parse([]byte(`{"schemas":["` + UserSchema + `"],"userName":"alice","active":"True","groups":[{"value":"x"}],"nickName":"al","externalId":"e1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d, Document{"userName": "alice", "active": true, "externalId": "e1"}) {
		t.Fatal(d)
	}
	for _, body := range []string{`{"displayName":"no name"}`, `{"userName":"  "}`, `[]`, `{"userName":1}`, `{"userName":"a","active":"maybe"}`} {
		var se *Error
		if _, err := User.Parse([]byte(body)); !errors.As(err, &se) || se.Status != 400 {
			t.Fatal("accepted", body, err)
		}
	}
}

// Authentik 2026.11.1 sends its attribute changes as a PatchOp message
// without the schemas member (ADR 0220): it is read as one, while a body
// naming another schema, or carrying no operations, is still refused.
func TestParsePatchWithoutSchemas(t *testing.T) {
	ops, err := ParsePatch([]byte(`{"Operations": [{"op": "replace", "value": {"displayName": "Platform", "schemas": ["` + GroupSchema + `"], "externalId": "d74a85fb"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Group.Apply(Document{"displayName": "Engineering", "members": []any{map[string]any{"value": "a"}}}, ops)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Document{"displayName": "Platform", "externalId": "d74a85fb", "members": []any{map[string]any{"value": "a"}}}); !reflect.DeepEqual(out, want) {
		t.Fatal(out)
	}
	for _, body := range []string{
		`{"schemas":["` + GroupSchema + `"],"Operations":[{"op":"replace","value":{"displayName":"x"}}]}`,
		`{"Operations":[]}`,
		`{"schemas":[],"Operations":[]}`,
		`{"displayName":"x"}`,
	} {
		var se *Error
		if _, err := ParsePatch([]byte(body)); !errors.As(err, &se) || se.Status != 400 {
			t.Fatal("accepted", body, err)
		}
	}
}

func TestPatchMembers(t *testing.T) {
	d := Document{"displayName": "eng", "members": []any{map[string]any{"value": "a"}, map[string]any{"value": "b"}}}
	ops, err := ParsePatch([]byte(`{"schemas":["` + PatchSchema + `"],"Operations":[
		{"op":"Add","path":"members","value":[{"value":"c"},{"value":"a"}]},
		{"op":"remove","path":"members[value eq \"b\"]"},
		{"op":"replace","value":{"displayName":"engineering","externalId":"g1"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Group.Apply(d, ops)
	if err != nil {
		t.Fatal(err)
	}
	want := Document{"displayName": "engineering", "externalId": "g1", "members": []any{map[string]any{"value": "a"}, map[string]any{"value": "c"}}}
	if !reflect.DeepEqual(out, want) {
		t.Fatal(out)
	}
	if len(d["members"].([]any)) != 2 {
		t.Fatal("Apply changed its input")
	}
	// Removing a required attribute, patching a read-only one or an unknown
	// path is refused.
	for _, body := range []string{
		`{"schemas":["` + PatchSchema + `"],"Operations":[{"op":"remove","path":"displayName"}]}`,
		`{"schemas":["` + PatchSchema + `"],"Operations":[{"op":"replace","path":"nope","value":"x"}]}`,
		`{"schemas":["` + PatchSchema + `"],"Operations":[{"op":"replace","path":"members[value eq \"zz\"]","value":{"value":"q"}}]}`,
	} {
		ops, err := ParsePatch([]byte(body))
		if err == nil {
			_, err = Group.Apply(d, ops)
		}
		if err == nil {
			t.Fatal("applied", body)
		}
	}
	if _, err := User.parsePath("groups"); err == nil {
		t.Fatal("patched a read-only attribute")
	}
	for _, body := range []string{`{"schemas":["urn:example:other"],"Operations":[{"op":"add","path":"members","value":[]}]}`, `{"schemas":["` + PatchSchema + `"],"Operations":[{"op":"move","path":"x"}]}`,
		`{"schemas":["` + PatchSchema + `"],"Operations":[{"op":"remove"}]}`} {
		if _, err := ParsePatch([]byte(body)); err == nil {
			t.Fatal("parsed", body)
		}
	}
}

func TestFilterAndProjection(t *testing.T) {
	resource := map[string]any{"id": "ID1", "userName": "Alice", "active": false, "schemas": []string{UserSchema},
		"groups": []any{map[string]any{"value": "g1", "display": "Eng"}}}
	for filter, want := range map[string]bool{`userName eq "alice"`: true, `userName sw "al"`: true, `userName eq "bob"`: false, `active eq false`: true,
		`groups.value eq "g1"`: true, `displayName pr`: false, `id eq "id1"`: false, `urn:ietf:params:scim:schemas:core:2.0:User:userName co "lic"`: true} {
		f, err := ParseFilter(filter)
		if err != nil {
			t.Fatal(filter, err)
		}
		if f.Match(resource) != want {
			t.Fatal(filter, !want)
		}
	}
	for _, filter := range []string{`userName eq "a" and active eq true`, `userName gt "a"`, `userName eq alice`, `(userName eq "a")`} {
		if _, err := ParseFilter(filter); err == nil {
			t.Fatal("parsed", filter)
		}
	}
	if got := User.Project(resource, "active", ""); !reflect.DeepEqual(got, map[string]any{"id": "ID1", "userName": "Alice", "active": false, "schemas": []string{UserSchema}}) {
		t.Fatal(got)
	}
	if got := User.Project(resource, "", "groups,userName"); got["groups"] != nil || got["userName"] != "Alice" {
		t.Fatal(got)
	}
}
