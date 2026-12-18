// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// Bounds on unpacking one package for SBOM generation.
const (
	sbomUnpackFiles = 20000
	sbomUnpackBytes = 1 << 30
)

var errNotArchive = errors.New("not a tar or zip archive")

// generateSBOM runs the pinned syft over one package's verified bytes and
// returns CycloneDX and SPDX SBOMs of the packages it finds. The bytes are unpacked
// without running anything: regular files only, with clean relative names
// and bounded size. Java archives stay whole, as syft reads them itself.
// syft runs as the scanner does, in a private directory with an empty
// environment, offline, with time and output limits. An SBOM naming no
// package is refused, so missing evidence never reads as clean.
func generateSBOM(ctx context.Context, syft, dir, artifactPath, digest string, content []byte) ([]byte, []byte, string) {
	work, err := os.MkdirTemp(dir, "sbom-")
	if err != nil {
		return nil, nil, "cannot create the SBOM directory"
	}
	defer os.RemoveAll(work)
	input, tmp := filepath.Join(work, "input"), filepath.Join(work, "tmp")
	if os.MkdirAll(input, 0700) != nil || os.MkdirAll(tmp, 0700) != nil {
		return nil, nil, "cannot stage the package bytes"
	}
	name := path.Base(artifactPath)
	if name == "." || name == "/" || strings.ContainsAny(name, `\`) {
		name = "package"
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".jar", ".war", ".ear", ".hpi", ".jpi", ".aar":
		if os.WriteFile(filepath.Join(input, name), content, 0600) != nil {
			return nil, nil, "cannot stage the package bytes"
		}
	default:
		err := unpackPackage(content, input)
		if errors.Is(err, errNotArchive) {
			err = os.WriteFile(filepath.Join(input, name), content, 0600)
		}
		if err != nil {
			return nil, nil, "the package could not be unpacked for SBOM generation: " + err.Error()
		}
	}
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cdxFile, spdxFile := filepath.Join(work, "bom.cdx.json"), filepath.Join(work, "bom.spdx.json")
	cmd := scannerCommand(run, syft, []string{dir}, work, "scan", "dir:"+input, "--override-default-catalogers", "image,directory",
		"--source-name", artifactPath, "--source-version", digest, "--output", "cyclonedx-json="+cdxFile, "--output", "spdx-json="+spdxFile, "--quiet")
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + tmp, "PATH=/usr/bin:/bin", "SYFT_CHECK_FOR_APP_UPDATE=false", "NO_COLOR=1"}
	stderr := &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = io.Discard, stderr
	err = cmd.Run()
	switch {
	case run.Err() != nil:
		return nil, nil, "the SBOM generator exceeded its time limit"
	case err != nil:
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		return nil, nil, "the SBOM generator failed: " + lines[len(lines)-1]
	}
	read := func(file string) []byte {
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > store.MaxSBOMBytes {
			return nil
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil
		}
		return data
	}
	cdx, spdx := read(cdxFile), read(spdxFile)
	if cdx == nil || spdx == nil {
		return nil, nil, "the generated SBOM exceeded its size limit or could not be read"
	}
	_, _, components, err := store.ParseSBOM(cdx)
	if err != nil {
		return nil, nil, "the generated SBOM could not be read"
	}
	packages := 0
	for _, c := range components {
		if c.PURL != "" {
			packages++
		}
	}
	if packages == 0 {
		return nil, nil, "the SBOM generator found no package in these bytes"
	}
	return cdx, spdx, ""
}

// unpackPackage writes the regular files of a gzip tar, tar or zip archive
// under dst. Names must be clean and relative; links, devices and duplicate
// names are skipped; the file count and expanded size are bounded.
func unpackPackage(content []byte, dst string) error {
	files, total := 0, int64(0)
	write := func(name string, r io.Reader) error {
		name = strings.TrimPrefix(name, "./")
		clean := path.Clean(name)
		if name == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) || strings.ContainsAny(clean, "\\\x00") {
			return errors.New("an entry has an unsafe name")
		}
		if files++; files > sbomUnpackFiles {
			return errors.New("too many files")
		}
		target := filepath.Join(dst, filepath.FromSlash(clean))
		if rel, err := filepath.Rel(dst, target); err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return errors.New("an entry has an unsafe name")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		if err != nil {
			return err
		}
		n, err := io.Copy(f, io.LimitReader(r, sbomUnpackBytes-total+1))
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if total += n; total > sbomUnpackBytes {
			return errors.New("the expanded package is too large")
		}
		return err
	}
	fromTar := func(r io.Reader) error {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return errors.New("the tar archive is unreadable")
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if err := write(h.Name, tr); err != nil {
				return err
			}
		}
	}
	switch {
	case bytes.HasPrefix(content, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(bytes.NewReader(content))
		if err != nil {
			return errors.New("the gzip stream is unreadable")
		}
		defer gz.Close()
		return fromTar(gz)
	case len(content) > 262 && string(content[257:262]) == "ustar":
		return fromTar(bytes.NewReader(content))
	case bytes.HasPrefix(content, []byte("PK\x03\x04")):
		z, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			return errors.New("the zip archive is unreadable")
		}
		for _, f := range z.File {
			if !f.Mode().IsRegular() {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return errors.New("the zip archive is unreadable")
			}
			err = write(f.Name, r)
			r.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	return errNotArchive
}
