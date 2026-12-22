// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/store"
)

const pluginFields = `.include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created","property")`
const lookupZIP = `items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"approved","path":"notes/1.0.0","name":"notes-1.0.0.zip"}]}]})` + pluginFields
const lookupIndex = `items.find({"$or":[{"$and":[{"repo":"approved","path":".","name":"marketplace.json"}]}]})` + pluginFields

func TestAgentPluginLookupOnlyAcceptsExactFiles(t *testing.T) {
	for q, path := range map[string]string{lookupZIP: "notes/1.0.0/notes-1.0.0.zip", lookupIndex: "marketplace.json"} {
		repo, got, ok := pluginLookup(q)
		if !ok || repo != "approved" || path != got {
			t.Fatal(repo, got, ok)
		}
	}
	for _, query := range []string{
		lookupZIP + lookupZIP, lookupIndex + ".sort()", strings.Replace(lookupIndex, "marketplace.json", "any.json", 1),
		strings.Replace(lookupZIP, `"repo":`, `"repo":"other","repo":`, 1),
		strings.Replace(lookupZIP, "approved", "*", 1),
		strings.Replace(lookupZIP, "1.0.0", "1.0.1", 1),
		strings.Replace(lookupZIP, `"$ne"`, `"$match"`, 1),
		strings.Replace(lookupZIP, `"$and":[`, `"$and":[{},`, 1),
		strings.Replace(lookupZIP, `"$or":[`, `"$or":[{},`, 1),
		strings.Replace(lookupZIP, `"repo":`, `"extra":true,"repo":`, 1),
	} {
		if _, _, ok := pluginLookup(query); ok {
			t.Fatal("unexpected lookup", query)
		}
	}
}

func FuzzPluginLookup(f *testing.F) {
	f.Add(lookupZIP)
	f.Add(lookupIndex)
	f.Fuzz(func(t *testing.T, query string) {
		if len(query) > 2048 {
			return
		}
		repo, path, ok := pluginLookup(query)
		if !ok {
			return
		}
		_, index := pluginMarketplaces[path]
		_, zip := agentplugins.ParsePath(path)
		if !store.Name.MatchString(repo) || repo == "api" || index == zip {
			t.Fatal(repo, path)
		}
	})
}
