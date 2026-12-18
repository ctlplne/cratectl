// SPDX-License-Identifier: BUSL-1.1
package hfhub

import (
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	// MaxCardBytes bounds the README read for card metadata; a larger README
	// has none.
	MaxCardBytes   = 256 << 10
	maxFrontMatter = 64 << 10
	maxCardTags    = 256
	maxCardTag     = 128
)

// Card is the metadata a model or dataset card's YAML front matter declares,
// as Hub listings filter on it.
type Card struct {
	// Tags are the card's tags with the library, pipeline tag, licenses,
	// languages, datasets, base models and task categories it names, as the
	// Hub derives a repository's tags.
	Tags        []string
	PipelineTag string
	LibraryName string
	// Data is the front matter itself, for cardData.
	Data map[string]any
}

// ParseCard reads a README's YAML front matter, between "---" lines at its
// start, and nothing else of it. A README without front matter, or whose
// front matter is not a YAML mapping, has no card metadata.
func ParseCard(readme []byte) (Card, bool) {
	if len(readme) > MaxCardBytes || !utf8.Valid(readme) {
		return Card{}, false
	}
	text := strings.ReplaceAll(strings.TrimPrefix(string(readme), "\uFEFF"), "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	if !ok {
		return Card{}, false
	}
	front, _, ok := strings.Cut("\n"+rest, "\n---\n")
	if !ok {
		front, ok = strings.CutSuffix("\n"+rest, "\n---")
	}
	if !ok || len(front) > maxFrontMatter {
		return Card{}, false
	}
	var data map[string]any
	if yaml.Unmarshal([]byte(front), &data) != nil {
		return Card{}, false
	}
	safe, _ := jsonSafe(data, 0).(map[string]any)
	card := Card{Data: safe, PipelineTag: cardString(data["pipeline_tag"]), LibraryName: cardString(data["library_name"])}
	seen := map[string]bool{}
	add := func(prefix string, values []string) {
		for _, v := range values {
			if tag := prefix + v; !seen[tag] && len(card.Tags) < maxCardTags && validCardTag(tag) {
				seen[tag] = true
				card.Tags = append(card.Tags, tag)
			}
		}
	}
	add("", cardStrings(data["tags"]))
	add("", []string{card.LibraryName, card.PipelineTag})
	add("license:", cardStrings(data["license"]))
	add("", cardStrings(data["language"]))
	add("dataset:", cardStrings(data["datasets"]))
	add("base_model:", cardStrings(data["base_model"]))
	add("task_categories:", cardStrings(data["task_categories"]))
	if !validCardTag(card.PipelineTag) {
		card.PipelineTag = ""
	}
	if !validCardTag(card.LibraryName) {
		card.LibraryName = ""
	}
	return card, true
}

// ValidCardTag reports a tag a listing may filter on.
func ValidCardTag(tag string) bool { return validCardTag(tag) }

func validCardTag(tag string) bool {
	return tag != "" && len(tag) <= maxCardTag && utf8.ValidString(tag) && strings.IndexFunc(tag, func(r rune) bool { return unicode.IsControl(r) }) < 0
}

func cardString(v any) string {
	s, _ := v.(string)
	return s
}

func cardStrings(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// jsonSafe keeps the front matter values JSON can carry: maps with string
// keys, lists, strings, numbers, booleans and null, at most 32 levels deep.
// Timestamps become RFC 3339 text; other values are dropped.
func jsonSafe(v any, depth int) any {
	if depth > 32 {
		return nil
	}
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = jsonSafe(item, depth+1)
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, jsonSafe(item, depth+1))
		}
		return out
	case string, bool, int, int64, uint64, float64, nil:
		if f, ok := v.(float64); ok && (math.IsInf(f, 0) || math.IsNaN(f)) {
			return nil
		}
		return v
	case time.Time:
		return v.UTC().Format(time.RFC3339Nano)
	}
	return nil
}
