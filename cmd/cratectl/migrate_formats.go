// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/debian"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/rpm"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
)

// Nexus stores an npm tarball at NAME/-/BASENAME-VERSION.tgz beside the
// package document, and a Python distribution at packages/NAME/VERSION/FILE
// beside the simple index pages. cratectl derives package documents and
// indexes from the files themselves, so only the files are migrated.
var (
	nexusNPMTarball = regexp.MustCompile(`^((?:@[a-z0-9][a-z0-9._~-]*/)?([a-z0-9][a-z0-9._~-]*))/-/([^/]+)\.tgz$`)
	nexusPythonFile = regexp.MustCompile(`^packages/([^/]+)/([^/]+)/([^/]+\.(?:whl|tar\.gz|zip))$`)
)

// maxNPMMigrationBytes bounds one npm tarball, which is sent inline in its
// publication document.
const maxNPMMigrationBytes = 256 << 20

// migrationTarget maps a source asset to the cratectl path it is published
// at. derived reports a source asset cratectl rebuilds from the files, such
// as an npm package document or a Python index page, which is not copied.
func migrationTarget(format, source string) (target string, derived bool) {
	switch format {
	case "npm":
		m := nexusNPMTarball.FindStringSubmatch(source)
		if m == nil {
			return "", true
		}
		name, base := m[1], m[2]
		version, ok := strings.CutPrefix(m[3], base+"-")
		if !ok || version == "" {
			return "", true
		}
		return name + "/-/" + name + "-" + version + ".tgz", false
	case "pypi", "python":
		m := nexusPythonFile.FindStringSubmatch(source)
		if m == nil {
			return "", true
		}
		return m[3], false
	case "maven", "maven2":
		// cratectl computes every Maven file's checksums and serves them at
		// the checksum paths; it stores no checksum file (ADR 0223).
		if _, algorithm := store.SplitMavenChecksumPath(source); algorithm != "" {
			return "", true
		}
		return source, false
	case "rpm":
		// Repository metadata is derived from the packages; a package without a
		// canonical location has none in cratectl.
		if !strings.HasSuffix(source, ".rpm") {
			return "", true
		}
		if !rpm.ValidLocation(source) {
			return "", false
		}
		return source, false
	}
	return source, false
}

// publishMigrated sends one verified source file to cratectl the way the
// format publishes it.
func publishMigrated(ctx context.Context, n nexusSource, target agentClient, a migrationAction, file *os.File) error {
	switch a.Format {
	case "npm":
		return publishMigratedNPM(ctx, n, target, a, file)
	case "pypi", "python":
		return publishMigratedPython(ctx, target, a, file)
	case "rpm":
		if a.Size > rpm.MaxPackageBytes {
			return errors.New("RPM package exceeds cratectl's package budget")
		}
		return publishMigratedNative(ctx, target, "/rpm/", a, file)
	case "deb":
		if a.Size > debian.MaxArchiveBytes {
			return errors.New("Debian package exceeds cratectl's archive budget")
		}
		return publishMigratedNative(ctx, target, "/apt/", a, file)
	case "ansible":
		return publishMigratedAnsible(ctx, target, a, file)
	case "gem":
		if a.Size > rubygem.MaxGemBytes {
			return errors.New("gem exceeds cratectl's gem budget")
		}
		return publishMigratedNativeAt(ctx, target, "POST", target.base+"/rubygems/"+a.Target+"/api/v1/gems", a, file)
	}
	put, err := http.NewRequestWithContext(ctx, "PUT", target.base+"/r/"+a.Target+"/"+(&url.URL{Path: a.TargetPath}).EscapedPath(), file)
	if err != nil {
		return err
	}
	put.ContentLength = a.Size
	put.Header.Set("X-Checksum-Sha256", a.SHA256)
	return sendMigrated(target, put)
}

func sendMigrated(target agentClient, request *http.Request) error {
	request.Header.Set("Authorization", "Bearer "+target.token)
	result, err := target.client.Do(request)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(result.Body, 4096))
	result.Body.Close()
	if result.StatusCode != 201 && result.StatusCode != 200 {
		return fmt.Errorf("cratectl answered HTTP %d: %s", result.StatusCode, bytes.TrimSpace(body))
	}
	return nil
}

// publishMigratedNative publishes one RPM or Debian package at its canonical
// location under the format's prefix, where cratectl reads the package's
// header or control stanza and refuses a package that names another
// location, and checks that cratectl stored exactly the verified bytes.
func publishMigratedNative(ctx context.Context, target agentClient, prefix string, a migrationAction, file *os.File) error {
	return publishMigratedNativeAt(ctx, target, "PUT", target.base+prefix+a.Target+"/"+(&url.URL{Path: a.TargetPath}).EscapedPath(), a, file)
}

// publishMigratedNativeAt sends one package to a format's publication
// endpoint and checks that cratectl stored exactly the verified bytes; a
// gem goes to the RubyGems push API, which answers 200.
func publishMigratedNativeAt(ctx context.Context, target agentClient, method, endpoint string, a migrationAction, file *os.File) error {
	put, err := http.NewRequestWithContext(ctx, method, endpoint, file)
	if err != nil {
		return err
	}
	put.ContentLength = a.Size
	put.Header.Set("Authorization", "Bearer "+target.token)
	result, err := target.client.Do(put)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(result.Body, 4096))
	result.Body.Close()
	if result.StatusCode != 201 && !(method == "POST" && result.StatusCode == 200) {
		return fmt.Errorf("cratectl answered HTTP %d: %s", result.StatusCode, bytes.TrimSpace(body))
	}
	if stored := result.Header.Get("X-Checksum-Sha256"); stored != a.SHA256 {
		return fmt.Errorf("cratectl stored SHA-256 %q, not the verified source digest", stored)
	}
	return nil
}

// publishMigratedNPM publishes one tarball as its version, with the source's
// dist-tags that name that version.
func publishMigratedNPM(ctx context.Context, n nexusSource, target agentClient, a migrationAction, file *os.File) error {
	name, rest, _ := strings.Cut(a.TargetPath, "/-/")
	version := strings.TrimSuffix(strings.TrimPrefix(rest, name+"-"), ".tgz")
	if a.Size > maxNPMMigrationBytes {
		return errors.New("npm tarball exceeds the migration's inline publication budget")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxNPMMigrationBytes+1))
	if err != nil {
		return err
	}
	tags := map[string]string{}
	// The source's package document names the version's dist-tags: Nexus
	// serves it under the repository, Pulp under its distribution.
	document := "/repository/" + url.PathEscape(a.Source) + "/" + strings.Replace(url.PathEscape(name), "%40", "@", 1)
	if n.kind == "pulp" {
		repo, err := pulpFind(ctx, n, a.Source)
		if err != nil {
			return err
		}
		served, err := pulpServing(ctx, n, repo)
		if err != nil {
			return err
		}
		document = "/pulp/content/" + served.basePath + "/" + strings.Replace(url.PathEscape(name), "%40", "@", 1)
	}
	if raw, _, status, err := n.get(ctx, document, 16<<20); err == nil && status == 200 {
		var document struct {
			Tags map[string]string `json:"dist-tags"`
		}
		if json.Unmarshal(raw, &document) == nil {
			for tag, named := range document.Tags {
				if named == version {
					tags[tag] = version
				}
			}
		}
	}
	doc, err := json.Marshal(map[string]any{"_id": name, "name": name, "dist-tags": tags,
		"versions": map[string]any{version: map[string]any{"name": name, "version": version,
			"dist": map[string]string{"shasum": crypt.SHA1(data), "integrity": crypt.Integrity(data)}}},
		"_attachments": map[string]any{name + "-" + version + ".tgz": map[string]any{"content_type": "application/octet-stream",
			"data": base64.StdEncoding.EncodeToString(data), "length": len(data)}}})
	if err != nil {
		return err
	}
	put, err := http.NewRequestWithContext(ctx, "PUT", target.base+"/npm/"+a.Target+"/"+url.PathEscape(name), bytes.NewReader(doc))
	if err != nil {
		return err
	}
	put.Header.Set("Content-Type", "application/json")
	return sendMigrated(target, put)
}

// publishMigratedPython uploads one distribution through the upload API,
// streaming it with its name, version and SHA-256.
func publishMigratedPython(ctx context.Context, target agentClient, a migrationAction, file *os.File) error {
	m := nexusPythonFile.FindStringSubmatch(a.Path)
	if m == nil {
		return errors.New("not a Python distribution path")
	}
	reader, writer := io.Pipe()
	form := multipart.NewWriter(writer)
	go func() {
		err := func() error {
			for _, field := range [][2]string{{":action", "file_upload"}, {"protocol_version", "1"}, {"name", m[1]}, {"version", m[2]}, {"sha256_digest", a.SHA256}} {
				if err := form.WriteField(field[0], field[1]); err != nil {
					return err
				}
			}
			part, err := form.CreateFormFile("content", m[3])
			if err != nil {
				return err
			}
			if _, err := io.Copy(part, file); err != nil {
				return err
			}
			return form.Close()
		}()
		writer.CloseWithError(err)
	}()
	post, err := http.NewRequestWithContext(ctx, "POST", target.base+"/pypi/"+a.Target+"/", reader)
	if err != nil {
		reader.Close()
		return err
	}
	post.Header.Set("Content-Type", form.FormDataContentType())
	return sendMigrated(target, post)
}

// publishMigratedAnsible publishes a collection through the Galaxy upload
// API, with its SHA-256 as ansible-galaxy collection publish sends it, or
// puts a role at its role path (ADR 0226). Neither answers with the stored
// digest; verify compares it.
func publishMigratedAnsible(ctx context.Context, target agentClient, a migrationAction, file *os.File) error {
	if a.Size > galaxy.MaxArchiveBytes {
		return errors.New("Ansible archive exceeds cratectl's archive budget")
	}
	if strings.HasPrefix(a.TargetPath, galaxy.RoleDirectory) {
		put, err := http.NewRequestWithContext(ctx, "PUT", target.base+"/ansible/"+a.Target+"/"+(&url.URL{Path: a.TargetPath}).EscapedPath(), file)
		if err != nil {
			return err
		}
		put.ContentLength = a.Size
		return sendMigrated(target, put)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("sha256", a.SHA256); err != nil {
		return err
	}
	part, err := form.CreateFormFile("file", path.Base(a.TargetPath))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, io.LimitReader(file, galaxy.MaxArchiveBytes+1)); err != nil {
		return err
	}
	if err := form.Close(); err != nil {
		return err
	}
	post, err := http.NewRequestWithContext(ctx, "POST", target.base+"/ansible/"+a.Target+"/v3/artifacts/collections/", &body)
	if err != nil {
		return err
	}
	post.Header.Set("Content-Type", form.FormDataContentType())
	post.Header.Set("Authorization", "Bearer "+target.token)
	result, err := target.client.Do(post)
	if err != nil {
		return err
	}
	answer, _ := io.ReadAll(io.LimitReader(result.Body, 4096))
	result.Body.Close()
	if result.StatusCode != http.StatusAccepted && result.StatusCode != http.StatusCreated && result.StatusCode != http.StatusOK {
		return fmt.Errorf("cratectl answered HTTP %d: %s", result.StatusCode, bytes.TrimSpace(answer))
	}
	return nil
}
