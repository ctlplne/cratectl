//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/p2"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock Maven 3.10.0 and Tycho 5.0.4 against p2 groups and retention (ADR
// 0208). Two hosted members each hold a build of the same bundle; through a
// group the first member owns it, so the group's view of the second leaves
// its copy out and refuses its download. Denying the owner's bundle then
// fails a group consumer closed, while the second member still serves its
// own copy directly; lifting the denial restores the group. A keep-one
// retention policy over a repository listing two versions of the bundle
// retires the older one: a consumer that requires it fails, one that takes
// the newest still compiles, and restoring it brings it back.
func TestP2GroupOwnersAndRetentionWithStockTycho(t *testing.T) {
	root, _ := filepath.Abs("../..")
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		java = javaHome(t, root)
	}
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	local := filepath.Join(root, ".cache/cratectl-p2-m2")
	maven := func(want bool, dir string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-Dmaven.repo.local=" + local}, mavenCentralMirror(t, t.TempDir())...), args...)...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "JAVA_HOME=" + java}, &out, &out
		if err := cmd.Run(); (err == nil) != want {
			text := out.String()
			t.Fatal("mvn", args, err, text[max(0, len(text)-4000):])
		}
	}
	p, done := newReplicationPairWith(t, "p2-group-other", false)
	defer done()
	for _, name := range []string{"p2-a", "p2-b", "p2-r"} {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: store.P2Format, Mode: "hosted", Access: "tenant"})
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "p2-all", Format: store.P2Format, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"p2-a", "p2-b"}}})
	reader := provisionReader(t, p, "p2-consumer")

	// produce builds the greeter bundle with a fixed qualifier.
	produce := func(qualifier, greeting string) (string, string) {
		t.Helper()
		producer := t.TempDir()
		writeFiles(t, producer, bundleFiles("parent", "greeter", "cratectl.p2.greeter", "Export-Package: cratectl.p2.greeter\n", "cratectl/p2/greeter/Greeter.java",
			"package cratectl.p2.greeter;\npublic final class Greeter { public static String greet() { return \""+greeting+"\"; } }\n"))
		writeFiles(t, producer, map[string]string{
			"pom.xml":           strings.NewReplacer("PARENT", "parent", "MODULES", "<module>greeter</module><module>site</module>", "REPOSITORIES", "").Replace(tychoParent),
			"site/pom.xml":      `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>cratectl.p2</groupId><artifactId>parent</artifactId><version>1.0.0-SNAPSHOT</version></parent><artifactId>site</artifactId><packaging>eclipse-repository</packaging></project>`,
			"site/category.xml": `<?xml version="1.0" encoding="UTF-8"?><site><bundle id="cratectl.p2.greeter" version="0.0.0"/></site>`,
		})
		maven(true, producer, "-DforceContextQualifier="+qualifier, "package")
		built := filepath.Join(producer, "site/target/repository")
		return built, "plugins/cratectl.p2.greeter_1.0.0." + qualifier + ".jar"
	}
	read := func(built, path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(built, path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	put := func(want int, repo, path string, body []byte) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/p2/"+repo+"/"+path, string(body)); w.Code != want {
			t.Fatal("PUT", repo, path, w.Code, want, w.Body.String())
		}
	}
	publish := func(repo, built, bundle string) {
		t.Helper()
		for _, path := range []string{bundle, "artifacts.jar", "content.jar"} {
			put(201, repo, path, read(built, path))
		}
	}
	// consume compiles a bundle against repository with stock Tycho; a
	// requirement pins the greeter's version, or takes any.
	runs := 0
	consume := func(want bool, repository, requirement string) {
		t.Helper()
		runs++
		os.RemoveAll(filepath.Join(local, "p2"))
		os.RemoveAll(filepath.Join(local, ".cache", "tycho"))
		consumer := t.TempDir()
		header := "Import-Package: cratectl.p2.greeter\n"
		if requirement != "" {
			header = "Require-Bundle: cratectl.p2.greeter;bundle-version=\"" + requirement + "\"\n"
		}
		writeFiles(t, consumer, bundleFiles("consumer", "app", "cratectl.p2.app"+strconv.Itoa(runs), header, "cratectl/p2/app/App.java",
			"package cratectl.p2.app;\npublic final class App { public static String run() { return cratectl.p2.greeter.Greeter.greet(); } }\n"))
		writeFiles(t, consumer, map[string]string{
			"pom.xml": strings.NewReplacer("PARENT", "consumer", "MODULES", "<module>app</module>",
				"REPOSITORIES", "<repositories><repository><id>cratectl</id><layout>p2</layout><url>"+p.base+"/p2/"+repository+"</url></repository></repositories>").Replace(tychoParent),
			"settings.xml": "<settings><servers><server><id>cratectl</id><username>p2-consumer</username><password>" + reader + "</password></server></servers></settings>",
		})
		maven(want, consumer, "-s", filepath.Join(consumer, "settings.xml"), "verify")
	}

	// Two members hold builds of the same bundle; the group's view of the
	// second leaves its copy out.
	first, firstBundle := produce("a1", "Hello from p2-a")
	second, secondBundle := produce("b1", "Hello from p2-b")
	publish("p2-a", first, firstBundle)
	publish("p2-b", second, secondBundle)
	consume(true, "p2-all", "")
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/p2-all/members/p2-b/artifacts.jar", ""); w.Code != 200 {
		t.Fatal("the group's view of p2-b", w.Code)
	} else if list, err := p2.ParseArtifacts(w.Body.Bytes()); err != nil || len(list) != 0 {
		t.Fatal("the group's view of p2-b offered a bundle p2-a owns", list, err)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/p2-all/members/p2-b/"+secondBundle, ""); w.Code != 404 {
		t.Fatal("the group served p2-b's copy of a bundle p2-a owns", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/p2/p2-all/members/p2-a/artifacts.jar", ""); w.Code < 400 {
		t.Fatal("another tenant read the group's view", w.Code)
	}

	// Denying the owner's bundle fails the group closed; the second member
	// still serves its own copy directly.
	p.deny("p2-a", firstBundle, crypt.Digest(read(first, firstBundle)))
	consume(false, "p2-all", "")
	consume(true, "p2-b", "")
	pairDecide(t, p, "p2-a", firstBundle, "allowed")
	consume(true, "p2-all", "")

	// A repository listing both of a bundle's versions, as a customer
	// assembles it from two stock builds.
	older, olderBundle := produce("v1", "Hello 1")
	newer, newerBundle := produce("v2", "Hello 2")
	merge := func(member, element string) []byte {
		t.Helper()
		var name, container, item, end string
		switch member {
		case "artifacts.xml":
			name, container, item, end = "artifacts.jar", "artifacts", `(?s)\s*<artifact classifier='osgi\.bundle' id='cratectl\.p2\.greeter' version='1\.0\.0\.v1'>.*?</artifact>`, "</artifacts>"
		default:
			name, container, item, end = "content.jar", "units", `(?s)\s*<unit id='cratectl\.p2\.greeter' version='1\.0\.0\.v1'[^>]*>.*?</unit>`, "</units>"
		}
		olderXML, newerXML := zipText(t, read(older, name), member), zipText(t, read(newer, name), member)
		entry := regexp.MustCompile(item).FindString(olderXML)
		size := regexp.MustCompile(`<` + container + ` size='([0-9]+)'>`)
		count := size.FindStringSubmatch(newerXML)
		if entry == "" || count == nil {
			t.Fatal("the stock builds' indexes changed shape", element)
		}
		n, _ := strconv.Atoi(count[1])
		merged := strings.Replace(size.ReplaceAllString(newerXML, "<"+container+" size='"+strconv.Itoa(n+1)+"'>"), end, entry+"\n  "+end, 1)
		return zipJar(t, member, merged)
	}
	put(201, "p2-r", olderBundle, read(older, olderBundle))
	put(201, "p2-r", newerBundle, read(newer, newerBundle))
	put(201, "p2-r", "artifacts.jar", merge("artifacts.xml", "artifact"))
	put(201, "p2-r", "content.jar", merge("content.xml", "unit"))
	consume(true, "p2-r", "[1.0.0.v1,1.0.0.v1]")

	// A keep-one policy retires the older version: a consumer requiring it
	// fails, one taking the newest compiles, and a restore brings it back.
	items, _ := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "p2-r", 1)
	retired := items[olderBundle]
	if retired.Status != "eligible" || items[newerBundle].Status != "newest" {
		t.Fatal("the retention plan", items)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/p2-r/artifacts.jar", ""); w.Code != 200 {
		t.Fatal("artifacts.jar", w.Code)
	} else if list, err := p2.ParseArtifacts(w.Body.Bytes()); err != nil || len(list) != 1 || list[0].Path != newerBundle {
		t.Fatal("the served index still lists the retired version", list, err)
	}
	consume(false, "p2-r", "[1.0.0.v1,1.0.0.v1]")
	consume(true, "p2-r", "")
	restoreRetired(t, p.s, p.sourceOwner, "p2-r", retired)
	consume(true, "p2-r", "[1.0.0.v1,1.0.0.v1]")
}

// zipText is a jar member's text.
func zipText(t *testing.T, raw []byte, member string) string {
	t.Helper()
	text, err := zipMemberText(raw, member)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func zipMemberText(raw []byte, member string) (string, error) {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", err
	}
	for _, f := range z.File {
		if f.Name == member {
			r, err := f.Open()
			if err != nil {
				return "", err
			}
			defer r.Close()
			b, err := io.ReadAll(io.LimitReader(r, p2.MaxIndexBytes))
			return string(b), err
		}
	}
	return "", os.ErrNotExist
}

// zipJar is a jar holding one member.
func zipJar(t *testing.T, member, text string) []byte {
	t.Helper()
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	w, err := z.Create(member)
	if err == nil {
		_, err = w.Write([]byte(text))
	}
	if err != nil || z.Close() != nil {
		t.Fatal("jar", member, err)
	}
	return out.Bytes()
}
