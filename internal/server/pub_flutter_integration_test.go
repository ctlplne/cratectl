//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

// TestPubFlutterPackagesWithStockFlutter publishes a Flutter package, which
// depends on the Flutter SDK and constrains the Flutter version, with stock
// flutter pub publish to a hosted repository. A Flutter application then
// resolves it with flutter pub get through a group of that repository and a
// proxy of pub.dev, which serves the Flutter SDK's own hosted dependencies,
// as a Flutter team configures PUB_HOSTED_URL. The application analyzes
// cleanly against the package's widgets and a widget test renders the
// package's widget. The repository serves the package's Flutter SDK
// dependency and constraint as published, and a reader cannot publish.
func TestPubFlutterPackagesWithStockFlutter(t *testing.T) {
	if publicJourney(t) {
		return
	}
	flutter, err := exec.LookPath("flutter")
	if err != nil {
		t.Fatal("stock flutter is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	// pub.dev's listings of popular packages exceed the harness's 1 MiB
	// object limit.
	if s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	const hostedRepo, proxyRepo, groupRepo = "flutter-hosted", "pub-dev", "flutter"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "flutter-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: hostedRepo, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxyRepo, Format: store.PubFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://pub.dev/", Networks: []string{"0.0.0.0/0", "::/0"}},
				Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}},
		store.Repository{Name: groupRepo, Format: store.PubFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{hostedRepo, proxyRepo}}})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	hosted, group := server.URL+"/pub/"+hostedRepo, server.URL+"/pub/"+groupRepo

	// Flutter keeps its SDK cache with the SDK, prepared before the run, and
	// its settings and the pub cache in this run's home.
	private := t.TempDir()
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(flutter, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(flutter) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache"),
			"PUB_HOSTED_URL=" + group, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "FLUTTER_SUPPRESS_ANALYTICS=true", "DART_SUPPRESS_ANALYTICS=true",
			"CI=true", "BOT=true", "LANG=en_US.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(token, dir string, args ...string) string {
		t.Helper()
		out, err := run(token, dir, args...)
		if err != nil {
			t.Fatal("flutter", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.SplitN(strings.TrimSpace(must(owner, private, "--version")), "\n", 2)[0])
	for _, url := range []string{hosted, group} {
		must(owner, private, "pub", "token", "add", url, "--env-var", "CRATECTL_PUB_TOKEN")
	}

	write := func(dir string, files map[string]string) string {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
		return dir
	}
	widgets := func(name, flutterConstraint string) string {
		return write(filepath.Join(private, "src", name), map[string]string{
			"pubspec.yaml": "name: " + name + "\nversion: 1.0.0\ndescription: An owned cratectl qualification package of Flutter widgets for hosted pub repositories.\n" +
				"repository: https://example.test/" + name + "\npublish_to: " + hosted + "\nenvironment:\n  sdk: ^3.6.0\n  flutter: \"" + flutterConstraint + "\"\n" +
				"dependencies:\n  flutter:\n    sdk: flutter\n",
			"LICENSE":      "Owned test fixture; no rights are granted.\n",
			"README.md":    "# " + name + "\n\nAn owned cratectl qualification package.\n",
			"CHANGELOG.md": "## 1.0.0\n\n- Qualification release.\n",
			"lib/" + name + ".dart": "import 'package:flutter/widgets.dart';\n\n/// Greets the reader of a hosted pub repository.\nclass Greeting extends StatelessWidget {\n" +
				"  /// Creates a greeting.\n  const Greeting({super.key});\n\n  @override\n  Widget build(BuildContext context) =>\n" +
				"      const Text('Hello from cratectl', textDirection: TextDirection.ltr);\n}\n",
		})
	}
	if out, err := run(reader, widgets("acme_widgets", ">=3.27.0"), "pub", "publish", "--force"); err == nil {
		t.Fatal("a reader published", out)
	}
	if out := must(owner, filepath.Join(private, "src", "acme_widgets"), "pub", "publish", "--force"); !strings.Contains(out, "Published") {
		t.Fatal("publish", out)
	}
	// The repository serves the package's Flutter SDK dependency and
	// constraint as published, which the client resolves against.
	var listing struct {
		Latest struct {
			Pubspec struct {
				Environment  map[string]string `json:"environment"`
				Dependencies map[string]any    `json:"dependencies"`
			} `json:"pubspec"`
		} `json:"latest"`
	}
	r := httptest.NewRequest(http.MethodGet, "/pub/"+groupRepo+"/api/packages/acme_widgets", nil)
	r.Header.Set("Authorization", "Bearer "+reader)
	r.Header.Set("Accept", pubMedia)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil || listing.Latest.Pubspec.Environment["flutter"] != ">=3.27.0" ||
		!strings.Contains(fmt.Sprint(listing.Latest.Pubspec.Dependencies["flutter"]), "sdk:flutter") {
		t.Fatal("the group's listing of the Flutter package", w.Code, w.Body.String())
	}

	// A reader's Flutter application resolves the package from the
	// repository, analyzes cleanly against its widgets and renders it.
	app := write(filepath.Join(private, "app"), map[string]string{
		"pubspec.yaml": "name: acme_app\nversion: 1.0.0\npublish_to: none\nenvironment:\n  sdk: ^3.6.0\n" +
			"dependencies:\n  flutter:\n    sdk: flutter\n  acme_widgets: ^1.0.0\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n",
		"lib/main.dart": "import 'package:acme_widgets/acme_widgets.dart';\nimport 'package:flutter/widgets.dart';\n\nvoid main() => runApp(const Greeting());\n",
		"test/greeting_test.dart": "import 'package:acme_widgets/acme_widgets.dart';\nimport 'package:flutter_test/flutter_test.dart';\n\n" +
			"void main() {\n  testWidgets('renders the hosted greeting', (tester) async {\n    await tester.pumpWidget(const Greeting());\n" +
			"    expect(find.text('Hello from cratectl'), findsOneWidget);\n  });\n}\n",
	})
	must(reader, app, "pub", "get")
	lock, err := os.ReadFile(filepath.Join(app, "pubspec.lock"))
	if err != nil || !bytes.Contains(lock, []byte("acme_widgets:")) || !bytes.Contains(lock, []byte(`url: "`+group+`/"`)) || bytes.Contains(lock, []byte("https://pub.dev")) {
		t.Fatal("pubspec.lock does not take every hosted package through the group", err, string(lock))
	}
	if !bytes.Contains(lock, []byte("vector_math:")) || !bytes.Contains(lock, []byte("collection:")) {
		t.Fatal("the Flutter SDK's hosted dependencies were not resolved through the group", string(lock))
	}
	if out := must(reader, app, "analyze", "--no-pub"); !strings.Contains(out, "No issues found") {
		t.Fatal("flutter analyze", out)
	}
	if out := must(reader, app, "test", "--no-pub"); !strings.Contains(out, "All tests passed") {
		t.Fatal("flutter test", out)
	}
}
