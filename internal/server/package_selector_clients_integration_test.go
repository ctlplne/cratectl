//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func stockTool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal("stock "+name+" is required; integration never silently skips", err)
	}
	return path
}

// curlPut uploads with stock curl for clients that publish nothing themselves.
func curlPut(t *testing.T, f *reclaimProcesses, token, path, media string, body []byte) (string, error) {
	t.Helper()
	dir := t.TempDir()
	header := lifecycleFile(t, dir, "header", []byte("Authorization: Bearer "+token+"\nContent-Type: "+media+"\n"))
	args := []string{"--disable", "--silent", "--show-error", "--fail-with-body", "--header", "@" + header, "--upload-file", lifecycleFile(t, dir, "body", body)}
	if f.ca != "" {
		args = append(args, "--cacert", f.ca)
	}
	return lifecycleClient(t, dir, token, nil, stockTool(t, "curl"), append(args, f.url()+path)...)
}

func composerAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	php, composer := stockTool(t, "php"), stockTool(t, "composer")
	return accessClient{
		publish: func(token, repo, name, text string) (string, error) {
			return curlPut(t, f, token, "/composer/"+repo+"/dist/"+name+"/1.0.0.zip", "application/zip", composerArchive(t, name, "1.0.0", "", text))
		},
		fetch: func(token, endpoint, name string) (string, string) {
			dir := t.TempDir()
			project, _ := json.Marshal(map[string]any{"name": "cratectl/consumer", "require": map[string]string{name: "1.0.0"},
				"repositories": []any{map[string]string{"type": "composer", "url": f.url() + "/composer/" + endpoint + "/"}, map[string]bool{"packagist.org": false}},
				"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
			lifecycleFile(t, dir, "composer.json", project)
			auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(f.url(), "https://"): map[string]string{"username": "token", "password": token}}})
			out, err := lifecycleClient(t, dir, token, []string{"HOME=" + dir, "COMPOSER_HOME=" + filepath.Join(dir, "home"), "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"),
				"COMPOSER_CAFILE=" + f.ca, "COMPOSER_NO_INTERACTION=1", "COMPOSER_AUTH=" + string(auth)},
				php, composer, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(dir, "vendor", filepath.FromSlash(name), "src", "owned.txt"))), out
		}}
}

func conanAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	conan := stockTool(t, "conan")
	// remote gives each call a fresh cache that knows only our server.
	remote := func(token, repo string) (string, func(args ...string) (string, error)) {
		t.Helper()
		dir := t.TempDir()
		for _, part := range []string{"cache/profiles", "recipe"} {
			if err := os.MkdirAll(filepath.Join(dir, part), 0700); err != nil {
				t.Fatal(err)
			}
		}
		lifecycleFile(t, dir, "cache/profiles/default", []byte("[settings]\nos=Linux\narch=x86_64\n"))
		lifecycleFile(t, dir, "cache/global.conf", []byte("core:non_interactive=True\n"))
		lifecycleFile(t, dir, "cache/remotes.json", []byte(`{"remotes":[{"name":"vault","url":"`+f.url()+"/conan/"+repo+`","verify_ssl":true}]}`))
		return dir, func(args ...string) (string, error) {
			return lifecycleClient(t, dir, token, []string{"HOME=" + dir, "CONAN_HOME=" + filepath.Join(dir, "cache"), "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + token,
				"NO_COLOR=1", "PYTHONDONTWRITEBYTECODE=1"}, conan, args...)
		}
	}
	return accessClient{
		publish: func(token, repo, name, text string) (string, error) {
			dir, run := remote(token, repo)
			lifecycleFile(t, dir, "recipe/conanfile.py", []byte(`from conan import ConanFile
from conan.tools.files import save
import os

class Fixture(ConanFile):
    name = "`+name+`"
    version = "1.0.0"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "words.txt"), "`+text+`")
`))
			if out, err := run("create", "recipe", "--no-remote"); err != nil {
				t.Fatal("conan create", err, out)
			}
			return run("upload", name+"/1.0.0", "-r", "vault", "--confirm")
		},
		fetch: func(token, endpoint, name string) (string, string) {
			dir, run := remote(token, endpoint)
			out, err := run("install", "--requires="+name+"/1.0.0", "-r", "vault", "--build=never", "--deployer=full_deploy", "--output-folder="+dir)
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(dir, "full_deploy", "host", name, "1.0.0", "share", "words.txt"))), out
		}}
}

func hubAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	hf := stockTool(t, "hf")
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		return lifecycleClient(t, dir, token, []string{"HOME=" + dir, "HF_HOME=" + filepath.Join(dir, "hf"), "HF_ENDPOINT=" + f.url() + "/huggingface/" + repo, "HF_TOKEN=" + token,
			"HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1", "HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "LC_ALL=C.UTF-8"}, hf, args...)
	}
	return accessClient{
		publish: func(token, repo, name, text string) (string, error) {
			dir := t.TempDir()
			model := filepath.Join(dir, "model")
			if err := os.Mkdir(model, 0700); err != nil {
				t.Fatal(err)
			}
			lifecycleFile(t, model, "words.txt", []byte(text))
			// The client asks the server to check a model card, and sends
			// large files apart from the commit.
			lifecycleFile(t, model, "README.md", []byte("---\nlicense: mit\n---\n# Words\n"))
			lifecycleFile(t, model, "model.safetensors", hfBytes(3, 300<<10))
			if out, err := run(token, repo, dir, "repos", "create", name, "--repo-type", "model"); err != nil {
				return out, err
			}
			return run(token, repo, dir, "upload", name, model, ".", "--commit-message", "words")
		},
		fetch: func(token, endpoint, name string) (string, string) {
			dir := t.TempDir()
			local := filepath.Join(dir, "local")
			out, err := run(token, endpoint, dir, "download", name, "--local-dir", local)
			if err != nil {
				return "", out
			}
			if !bytes.Equal(mustRead(t, filepath.Join(local, "model.safetensors")), hfBytes(3, 300<<10)) {
				t.Fatal("downloaded weights differ")
			}
			return string(mustRead(t, filepath.Join(local, "words.txt"))), out
		}}
}

// terraformAccess runs a stock Terraform client against the configuration in a
// fresh directory, with services on the plain loopback address.
func terraformAccess(t *testing.T, f *reclaimProcesses, token, configuration string) (string, string, error) {
	t.Helper()
	dir, client := t.TempDir(), iacClients(t)[0].path
	host := strings.TrimPrefix(f.url(), "http://")
	config := lifecycleFile(t, dir, "tofurc", []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+f.url()+"/terraform/_/modules/\"\n    \"providers.v1\" = \""+f.url()+"/terraform/_/providers/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+token+"\"\n}\n"))
	app := filepath.Join(dir, "app")
	if err := os.Mkdir(app, 0700); err != nil {
		t.Fatal(err)
	}
	lifecycleFile(t, app, "main.tf", []byte(configuration))
	out, err := lifecycleClient(t, app, token, []string{"HOME=" + dir, "TMPDIR=" + dir, "TF_CLI_CONFIG_FILE=" + config, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"},
		client, "init", "-input=false", "-no-color")
	return app, out, err
}

func terraformModuleAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	return accessClient{
		publish: func(token, repo, name, text string) (string, error) {
			return curlPut(t, f, token, "/terraform/"+repo+"/v1/modules/"+name+"/1.0.0", "application/gzip", tarGz(t, map[string]string{"main.tf": "# " + text + "\n"}))
		},
		fetch: func(token, endpoint, name string) (string, string) {
			app, out, err := terraformAccess(t, f, token, "module \"words\" {\n  source  = \""+host+"/"+endpoint+"__"+name+"\"\n  version = \"1.0.0\"\n}\n")
			if err != nil {
				return "", out
			}
			return strings.TrimPrefix(strings.TrimSpace(string(mustRead(t, filepath.Join(app, ".terraform", "modules", "words", "main.tf")))), "# "), out
		}}
}

func terraformProviderAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	host, platform := strings.TrimPrefix(reclaimPublicURL, "http://"), runtime.GOOS+"_"+runtime.GOARCH
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	key, err := crypt.NewOpenPGPEd25519Fixture(bytes.Repeat([]byte{7}, 32), created, "cratectl test publisher <publisher@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	type file struct {
		name string
		body []byte
	}
	return accessClient{
		// A release holds a signed list of its files. The program is only
		// text: init installs a provider and does not run it.
		publish: func(token, repo, name, text string) (string, error) {
			base := "terraform-provider-" + name + "_1.0.0"
			var program bytes.Buffer
			w := zip.NewWriter(&program)
			h := &zip.FileHeader{Name: "terraform-provider-" + name + "_v1.0.0"}
			h.SetMode(0755)
			member, err := w.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := member.Write([]byte(text)); err != nil || w.Close() != nil {
				t.Fatal("provider archive", err)
			}
			files := []file{{base + "_" + platform + ".zip", program.Bytes()}, {base + "_manifest.json", []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)}}
			slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.name, b.name) })
			sums := ""
			for _, f := range files {
				sums += crypt.Digest(f.body) + "  " + f.name + "\n"
			}
			signature, err := key.DetachSign([]byte(sums), created)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file{base + "_SHA256SUMS", []byte(sums)}, file{base + "_SHA256SUMS.sig", signature}, file{"signing-key.asc", key.PublicKey()})
			var bundle bytes.Buffer
			archive := tar.NewWriter(&bundle)
			for _, f := range files {
				if err := archive.WriteHeader(&tar.Header{Name: f.name, Mode: 0644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
					t.Fatal(err)
				}
				if _, err := archive.Write(f.body); err != nil {
					t.Fatal(err)
				}
			}
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			return curlPut(t, f, token, "/terraform/"+repo+"/v1/providers/"+repo+"/"+name+"/1.0.0", "application/x-tar", bundle.Bytes())
		},
		fetch: func(token, endpoint, name string) (string, string) {
			app, out, err := terraformAccess(t, f, token, "terraform {\n  required_providers {\n    words = {\n      source  = \""+host+"/"+endpoint+"/"+name+"\"\n      version = \"1.0.0\"\n    }\n  }\n}\n")
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(app, ".terraform", "providers", host, endpoint, name, "1.0.0", platform, "terraform-provider-"+name+"_v1.0.0"))), out
		}}
}
