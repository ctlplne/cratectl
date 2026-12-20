//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock Maven 3.10.0 and Tycho 5.0.4 against a real cratectld process: a
// published repository serves a consumer build; a second build's new
// bundle upload is cut off midway, so its artifacts index, which names that
// bundle, is refused and the consumer cannot compile against it; after a
// full publication the daemon is killed and restarted, and stock Tycho
// resolves and compiles against both bundles, the stored bytes are intact,
// and a bundle is refused under another name.
func TestP2SurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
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
	maven := func(want bool, dir string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-Dmaven.repo.local=" + local}, mavenCentralMirror(t, t.TempDir())...), args...)...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "JAVA_HOME=" + java}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			text := out.String()
			t.Fatal("mvn", args, err, text[max(0, len(text)-4000):])
		}
		return out.String()
	}
	const tenant, repo = "p2-process", "eclipse"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-p2")
	if code, out := f.request("POST", "/api/v1/repositories", "p2-process-repository", map[string]any{"name": repo, "format": store.P2Format, "mode": "hosted"}); code != 0 {
		t.Fatal("create the p2 repository", string(out))
	}
	reader := processReader(t, f, tenant, "p2-reader")
	greeter := bundleFiles("parent", "greeter", "cratectl.p2.greeter", "Export-Package: cratectl.p2.greeter\n", "cratectl/p2/greeter/Greeter.java",
		"package cratectl.p2.greeter;\npublic final class Greeter { public static String greet() { return \"Hello from a governed p2 repository\"; } }\n")
	extra := bundleFiles("parent", "extra", "cratectl.p2.extra", "Export-Package: cratectl.p2.extra\n", "cratectl/p2/extra/Extra.java",
		"package cratectl.p2.extra;\npublic final class Extra { public static String more() { return \"More from a governed p2 repository\"; } }\n")
	// produce builds a p2 repository of the named bundles with stock Tycho.
	produce := func(bundles ...map[string]string) string {
		t.Helper()
		producer := t.TempDir()
		var modules, site strings.Builder
		for _, files := range bundles {
			writeFiles(t, producer, files)
			for name := range files {
				if dir, ok := strings.CutSuffix(name, "/pom.xml"); ok {
					modules.WriteString("<module>" + dir + "</module>")
					site.WriteString(`<bundle id="cratectl.p2.` + dir + `" version="0.0.0"/>`)
				}
			}
		}
		modules.WriteString("<module>site</module>")
		writeFiles(t, producer, map[string]string{
			"pom.xml":           strings.NewReplacer("PARENT", "parent", "MODULES", modules.String(), "REPOSITORIES", "").Replace(tychoParent),
			"site/pom.xml":      `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>cratectl.p2</groupId><artifactId>parent</artifactId><version>1.0.0-SNAPSHOT</version></parent><artifactId>site</artifactId><packaging>eclipse-repository</packaging></project>`,
			"site/category.xml": `<?xml version="1.0" encoding="UTF-8"?><site>` + site.String() + `</site>`,
		})
		maven(true, producer, "package")
		return filepath.Join(producer, "site/target/repository")
	}
	read := func(built, path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(built, path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plugin := func(built, id string) string {
		t.Helper()
		found, _ := filepath.Glob(filepath.Join(built, "plugins", id+"_*.jar"))
		if len(found) != 1 {
			t.Fatal("the Tycho build produced no bundle", id, found)
		}
		return "plugins/" + filepath.Base(found[0])
	}
	put := func(want int, path string, body []byte) {
		t.Helper()
		if code, out := f.hosted("PUT", "/p2/"+repo+"/"+path, body); code != want {
			t.Fatal("PUT", path, code, want, string(out))
		}
	}
	// publish puts the bundles, then the indexes that name them.
	publish := func(built string, bundles ...string) {
		t.Helper()
		for _, path := range append(bundles, "artifacts.jar", "content.jar") {
			put(201, path, read(built, path))
		}
	}
	// consume compiles a bundle importing the named packages against the
	// repository with stock Tycho, with credentials from settings.xml.
	consume := func(want bool, imports ...string) {
		t.Helper()
		os.RemoveAll(filepath.Join(local, "p2"))
		os.RemoveAll(filepath.Join(local, ".cache", "tycho"))
		consumer := t.TempDir()
		var calls []string
		for _, pkg := range imports {
			calls = append(calls, map[string]string{"cratectl.p2.greeter": "cratectl.p2.greeter.Greeter.greet()", "cratectl.p2.extra": "cratectl.p2.extra.Extra.more()"}[pkg])
		}
		writeFiles(t, consumer, bundleFiles("consumer", "app", "cratectl.p2.app", "Import-Package: "+strings.Join(imports, ",")+"\n", "cratectl/p2/app/App.java",
			"package cratectl.p2.app;\npublic final class App { public static String run() { return "+strings.Join(calls, " + ")+"; } }\n"))
		writeFiles(t, consumer, map[string]string{
			"pom.xml": strings.NewReplacer("PARENT", "consumer", "MODULES", "<module>app</module>",
				"REPOSITORIES", "<repositories><repository><id>cratectl</id><layout>p2</layout><url>"+reclaimPublicURL+"/p2/"+repo+"</url></repository></repositories>").Replace(tychoParent),
			"settings.xml": "<settings><servers><server><id>cratectl</id><username>p2-reader</username><password>" + reader + "</password></server></servers></settings>",
		})
		maven(want, consumer, "-s", filepath.Join(consumer, "settings.xml"), "verify")
		if _, err := os.Stat(filepath.Join(consumer, "app/target/classes/cratectl/p2/app/App.class")); (err == nil) != want {
			t.Fatal("the consumer's compilation", imports, want, err)
		}
	}
	first := produce(greeter)
	publish(first, plugin(first, "cratectl.p2.greeter"))
	consume(true, "cratectl.p2.greeter")

	// The second build's new bundle is cut off midway; its index, which
	// names that bundle, is refused, and nothing of it is served.
	second := produce(greeter, extra)
	newBundle := plugin(second, "cratectl.p2.extra")
	put(201, plugin(second, "cratectl.p2.greeter"), read(second, plugin(second, "cratectl.p2.greeter")))
	interruptUpload(t, f, "/p2/"+repo+"/"+newBundle, read(second, newBundle))
	put(409, "artifacts.jar", read(second, "artifacts.jar"))
	consume(true, "cratectl.p2.greeter")
	consume(false, "cratectl.p2.greeter", "cratectl.p2.extra")

	// A full publication, then the daemon restarts.
	publish(second, newBundle)
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-p2-restarted")
	consume(true, "cratectl.p2.greeter", "cratectl.p2.extra")
	if code, raw := f.hosted("GET", "/p2/"+repo+"/"+newBundle, nil); code != 200 || !bytes.Equal(raw, read(second, newBundle)) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	put(400, "plugins/cratectl.p2.other_1.0.0.jar", read(second, newBundle))
}
