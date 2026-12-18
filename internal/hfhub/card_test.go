// SPDX-License-Identifier: BUSL-1.1
package hfhub

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestParseCardDerivesTagsFromFrontMatter(t *testing.T) {
	readme := "---\ntags:\n- demo\n- demo\nlibrary_name: transformers\npipeline_tag: text-classification\nlicense: mit\nlanguage: [en, fr]\n" +
		"datasets: demo/corpus\nbase_model: demo/base\n---\n# Card\n\n---\nnot front matter\n"
	card, ok := ParseCard([]byte(readme))
	want := []string{"demo", "transformers", "text-classification", "license:mit", "en", "fr", "dataset:demo/corpus", "base_model:demo/base"}
	if !ok || !slices.Equal(card.Tags, want) || card.PipelineTag != "text-classification" || card.LibraryName != "transformers" || card.Data["license"] != "mit" {
		t.Fatal(card, ok)
	}
	dataset, ok := ParseCard([]byte("\uFEFF---\r\ntask_categories:\r\n- text-classification\r\n---"))
	if !ok || !slices.Equal(dataset.Tags, []string{"task_categories:text-classification"}) {
		t.Fatal(dataset, ok)
	}
	for label, bad := range map[string]string{
		"no front matter":   "# Card\n",
		"unterminated":      "---\ntags: [a]\n",
		"not a mapping":     "---\n- a\n- b\n---\n",
		"invalid yaml":      "---\ntags: [a\n---\n",
		"too large":         "---\n" + strings.Repeat("x: y\n", MaxCardBytes/5) + "---\n",
		"excessive aliases": "---\na: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: [*g,*g,*g,*g,*g,*g,*g,*g,*g]\n---\n",
	} {
		if card, ok := ParseCard([]byte(bad)); ok && len(card.Tags) > 0 {
			t.Fatal("parsed", label, card)
		}
	}
	// Tags with control characters or beyond the bound are dropped.
	card, ok = ParseCard([]byte("---\ntags: [\"ok\", \"bad\\u0001\", \"" + strings.Repeat("x", 200) + "\"]\n---\n"))
	if !ok || !slices.Equal(card.Tags, []string{"ok"}) {
		t.Fatal(card, ok)
	}
}

func TestCardDataIsJSONSafe(t *testing.T) {
	card, ok := ParseCard([]byte("---\nmodel-index:\n  - results:\n      1: one\n        \nwhen: 2026-12-18T00:00:00Z\nscore: .inf\nnested: {a: [1, true, null]}\n---\n"))
	if !ok {
		t.Fatal("not parsed")
	}
	if _, err := json.Marshal(card.Data); err != nil {
		t.Fatal(err, card.Data)
	}
	if card.Data["when"] != "2026-12-18T00:00:00Z" || card.Data["score"] != nil {
		t.Fatal(card.Data)
	}
}
