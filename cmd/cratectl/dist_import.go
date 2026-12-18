// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vcs"
)

// cratectl dist-import imports a release bundle at a destination (ADR 0122).
// Offline, it verifies the customer's signature over the bundle document
// under independently trusted keys and every file's size and SHA-256, then
// publishes the files to the destination's repositories and writes a
// receipt for the source.
func runDistImport(args []string, out io.Writer) error {
	f := flag.NewFlagSet("dist-import", flag.ContinueOnError)
	bundle := f.String("bundle", "", "release bundle archive")
	key := f.String("trusted-key", "", "PEM public key that must have signed the bundle document")
	configuration := f.String("config", "", "owner-private client JSON for the destination cratectl")
	destination := f.String("destination", "", "this destination's name, as the source named it")
	receiptPath := f.String("receipt", "", "new file for the receipt to return to the source")
	timeout := f.Duration("timeout", time.Hour, "total time, at most 24h")
	var mappings []string
	f.Func("map", "SOURCE=TARGET repository mapping", func(v string) error { mappings = append(mappings, v); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *bundle == "" || *key == "" || *configuration == "" || !store.Name.MatchString(*destination) || *receiptPath == "" || len(mappings) == 0 || *timeout <= 0 || *timeout > 24*time.Hour {
		return errors.New("supply bundle, trusted-key, config, destination, receipt and --map SOURCE=TARGET")
	}
	targets := map[string]string{}
	for _, m := range mappings {
		src, dst, ok := strings.Cut(m, "=")
		if !ok || !store.Name.MatchString(src) || !store.Name.MatchString(dst) {
			return fmt.Errorf("invalid mapping %q", m)
		}
		targets[src] = dst
	}
	trusted, err := configfile.ReadBytes(*key, 64<<10, false)
	if err != nil {
		return errors.New("cannot read the trusted key")
	}
	target, closeTarget, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer closeTarget()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	doc, err := importBundle(ctx, *bundle, trusted, target, targets)
	if err != nil {
		return err
	}
	receipt := receiptFor(*destination, doc)
	raw, _ := json.MarshalIndent(receipt, "", " ")
	if err := configfile.WriteNewPrivateThen(*receiptPath, append(raw, '\n'), func() error { return nil }); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"imported": len(doc.Files), "release": doc.Name, "version": doc.Version, "manifest_digest": doc.ManifestDigest, "receipt": *receiptPath})
}

// closureObject is one object a VCS tag's closure listing names.
type closureObject struct{ path, id, digest string }

const (
	// maxClosureListing bounds one closure listing: every object a
	// release's tags may reach, each with its longest path.
	maxClosureListing = int64(store.MaxReleaseClosureObjects) * 320
	// maxLooseObject bounds one loose object a closure carries.
	maxLooseObject = int64(vcs.MaxObjectBytes) + 1<<20
	// maxBundleEntries bounds a bundle's entries: its documents, files,
	// closure listings and closure objects.
	maxBundleEntries = 2*store.MaxReleaseArtifacts + store.MaxReleaseClosureObjects + 2
)

// importBundle verifies a release bundle under the trusted key before
// reading any file, checks every file, and publishes them to the mapped
// target repositories only after the whole bundle verifies. A VCS tag is
// published with every object it reaches through the target's receive-pack
// (ADR 0186).
func importBundle(ctx context.Context, bundle string, trusted []byte, target agentClient, targets map[string]string) (store.BundleDocument, error) {
	input, err := os.Open(bundle)
	if err != nil {
		return store.BundleDocument{}, err
	}
	defer input.Close()
	work, err := os.MkdirTemp("", "cratectl-dist-")
	if err != nil {
		return store.BundleDocument{}, err
	}
	defer os.RemoveAll(work)
	var document []byte
	var envelope crypt.DSSEEnvelope
	signed, filesBegun := false, false
	var doc store.BundleDocument
	staged := map[string]string{}
	listed := map[int][]closureObject{}
	carried := map[string]bool{}
	objects := 0
	// verify checks, once and before any other entry is read, that the
	// signature covers exactly this document under the trusted key.
	verify := func() error {
		if doc.Format != "" {
			return nil
		}
		payloadType, payload, _, err := crypt.VerifyDSSE(envelope, []string{string(trusted)})
		if err != nil || payloadType != store.ReleaseBundlePayloadType || string(payload) != string(document) {
			return errors.New("the bundle document is not signed by the trusted key")
		}
		var parsed store.BundleDocument
		if json.Unmarshal(document, &parsed) != nil || parsed.Format != store.ReleaseBundleFormat && parsed.Format != store.ReleaseBundleFormatV2 {
			return errors.New("unsupported bundle document")
		}
		for _, file := range parsed.Files {
			if file.Closure != nil && parsed.Format != store.ReleaseBundleFormatV2 {
				return errors.New("unsupported bundle document")
			}
		}
		doc = parsed
		return nil
	}
	reader := tar.NewReader(io.LimitReader(input, 64<<30))
	for entries := 0; ; entries++ {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries > maxBundleEntries || header.Typeflag != tar.TypeReg {
			return store.BundleDocument{}, errors.New("the bundle is not a well-formed release bundle")
		}
		switch {
		case header.Name == "bundle.json" && document == nil && header.Size <= store.MaxBundleDocumentBytes:
			if document, err = io.ReadAll(io.LimitReader(reader, header.Size)); err != nil {
				return store.BundleDocument{}, err
			}
		case header.Name == "bundle.sig.json" && !signed && header.Size <= store.MaxBundleSignatureBytes:
			raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
			if err != nil || json.Unmarshal(raw, &envelope) != nil {
				return store.BundleDocument{}, errors.New("unreadable bundle signature")
			}
			signed = true
		case strings.HasPrefix(header.Name, "closures/") && document != nil && signed && !filesBegun:
			if err := verify(); err != nil {
				return store.BundleDocument{}, err
			}
			index := strings.TrimPrefix(header.Name, "closures/")
			n, err := strconv.Atoi(index)
			if err != nil || strconv.Itoa(n) != index || n < 0 || n >= len(doc.Files) || doc.Files[n].Closure == nil || listed[n] != nil || header.Size > maxClosureListing {
				return store.BundleDocument{}, errors.New("unexpected bundle entry " + header.Name)
			}
			raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
			if err != nil {
				return store.BundleDocument{}, err
			}
			list, err := closureListing(doc.Files[n], raw)
			if err != nil {
				return store.BundleDocument{}, err
			}
			if objects += len(list); objects > store.MaxReleaseClosureObjects {
				return store.BundleDocument{}, errors.New("the bundle's VCS tags reach too many objects")
			}
			listed[n] = list
			for _, o := range list {
				carried[o.digest] = true
			}
		case strings.HasPrefix(header.Name, "files/") && document != nil && signed:
			// Verify before reading any file: the signature must cover
			// exactly this bundle document under a trusted key.
			if err := verify(); err != nil {
				return store.BundleDocument{}, err
			}
			filesBegun = true
			digest := strings.TrimPrefix(header.Name, "files/")
			expected := int64(-1)
			for _, file := range doc.Files {
				if file.SHA256 == digest {
					expected = file.Size
				}
			}
			if expected < 0 && carried[digest] && header.Size <= maxLooseObject {
				// A closure object's digest is signed through its listing;
				// its bytes, checked against it, fix its size.
				expected = header.Size
			}
			if expected < 0 || expected != header.Size {
				return store.BundleDocument{}, fmt.Errorf("bundle file %s is not in the signed document", digest)
			}
			local := filepath.Join(work, digest)
			file, err := os.OpenFile(local, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return store.BundleDocument{}, err
			}
			h := crypt.SHA256()
			n, err := io.Copy(io.MultiWriter(file, h), io.LimitReader(reader, header.Size+1))
			file.Close()
			if err != nil || n != expected || hex.EncodeToString(h.Sum(nil)) != digest {
				return store.BundleDocument{}, fmt.Errorf("bundle file %s does not match its signed digest", digest)
			}
			staged[digest] = local
		default:
			return store.BundleDocument{}, errors.New("unexpected bundle entry " + header.Name)
		}
	}
	if !signed {
		return store.BundleDocument{}, errors.New("the bundle is unsigned; destinations accept only signed bundles")
	}
	if document == nil {
		return store.BundleDocument{}, errors.New("the bundle is not a well-formed release bundle")
	}
	if err := verify(); err != nil {
		return store.BundleDocument{}, err
	}
	for n, file := range doc.Files {
		if staged[file.SHA256] == "" {
			return store.BundleDocument{}, fmt.Errorf("the bundle is missing %s", file.Path)
		}
		if targets[file.Repository] == "" {
			return store.BundleDocument{}, fmt.Errorf("no --map for source repository %s", file.Repository)
		}
		if path.Clean(file.Path) != file.Path || strings.HasPrefix(file.Path, "/") || strings.HasPrefix(file.Path, "../") {
			return store.BundleDocument{}, errors.New("unsafe file path in the bundle")
		}
		if file.Closure == nil {
			continue
		}
		if listed[n] == nil {
			return store.BundleDocument{}, fmt.Errorf("the bundle is missing the objects %s reaches", file.Path)
		}
		for _, o := range listed[n] {
			if staged[o.digest] == "" {
				return store.BundleDocument{}, fmt.Errorf("the bundle is missing %s, which %s reaches", o.path, file.Path)
			}
		}
	}
	// Every tag's push is built, and each object checked against its name,
	// before anything is published.
	pushes := map[int]string{}
	for n, file := range doc.Files {
		if file.Closure != nil {
			if pushes[n], err = tagPush(work, n, file, listed[n], staged); err != nil {
				return store.BundleDocument{}, err
			}
		}
	}
	for _, file := range doc.Files {
		if file.Closure != nil {
			continue
		}
		body, err := os.Open(staged[file.SHA256])
		if err != nil {
			return store.BundleDocument{}, err
		}
		req, err := http.NewRequestWithContext(ctx, "PUT", target.base+"/r/"+targets[file.Repository]+"/"+(&url.URL{Path: file.Path}).EscapedPath(), body)
		if err != nil {
			body.Close()
			return store.BundleDocument{}, err
		}
		req.ContentLength = file.Size
		req.Header.Set("Authorization", "Bearer "+target.token)
		req.Header.Set("X-Checksum-Sha256", file.SHA256)
		response, err := target.client.Do(req)
		body.Close()
		if err != nil {
			return store.BundleDocument{}, err
		}
		io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		response.Body.Close()
		if response.StatusCode != 201 && response.StatusCode != 200 && response.StatusCode != 409 {
			return store.BundleDocument{}, fmt.Errorf("publishing %s answered HTTP %d", file.Path, response.StatusCode)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(pushes)) {
		if err := pushTag(ctx, target, targets[doc.Files[n].Repository], doc.Files[n], pushes[n]); err != nil {
			return store.BundleDocument{}, err
		}
	}
	return doc, nil
}

// closureListing checks a VCS tag's closure listing against the closure its
// signed document records and reads the objects it names, each an object of
// the tag's own repository name.
func closureListing(tag store.BundleFile, raw []byte) ([]closureObject, error) {
	name, rest, ok := vcs.Split(tag.Path)
	if _, isTag := vcs.TagName(rest); !ok || !isTag {
		return nil, fmt.Errorf("%s is not a VCS tag", tag.Path)
	}
	lines := strings.Split(string(raw), "\n")
	if crypt.Digest(raw) != tag.Closure.Digest || lines[len(lines)-1] != "" || len(lines)-1 != tag.Closure.Objects {
		return nil, fmt.Errorf("the closure listing of %s differs from its signed record", tag.Path)
	}
	out := make([]closureObject, 0, len(lines)-1)
	for _, line := range lines[:len(lines)-1] {
		objectPath, digest, ok := strings.Cut(line, " ")
		objectName, objectRest, split := vcs.Split(objectPath)
		id, isObject := vcs.ObjectID(objectRest)
		if !ok || !split || !isObject || objectName != name || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("the closure listing of %s names something other than its objects", tag.Path)
		}
		out = append(out, closureObject{path: objectPath, id: id, digest: digest})
	}
	return out, nil
}

// countingWriter counts the bytes written through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// tagPush writes the push that publishes a VCS tag: its ref update, then a
// pack of every object it reaches, each checked against the name its listing
// gives it.
func tagPush(work string, n int, tag store.BundleFile, objects []closureObject, staged map[string]string) (string, error) {
	_, rest, _ := vcs.Split(tag.Path)
	tagName, _ := vcs.TagName(rest)
	ref, err := os.ReadFile(staged[tag.SHA256])
	id := strings.TrimSuffix(string(ref), "\n")
	if err != nil || !vcs.ValidID(id) {
		return "", fmt.Errorf("%s does not name an object", tag.Path)
	}
	push := filepath.Join(work, "push-"+strconv.Itoa(n))
	file, err := os.OpenFile(push, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	out := &countingWriter{w: file}
	if _, err := out.Write(vcs.ReceivePackRequest([]vcs.Command{{Old: vcs.ZeroID, New: id, Ref: "refs/tags/" + tagName}})); err != nil {
		return "", err
	}
	pack, err := vcs.NewPackWriter(out, len(objects))
	if err != nil {
		return "", err
	}
	for _, o := range objects {
		compressed, err := os.ReadFile(staged[o.digest])
		if err != nil {
			return "", err
		}
		kind, content, err := vcs.Decode(compressed)
		if err != nil || crypt.GitObjectID(kind, content) != o.id {
			return "", fmt.Errorf("%s is not the object its listing names", o.path)
		}
		if err := pack.Add(kind, content); err != nil {
			return "", err
		}
		if out.n > vcs.MaxPackBytes {
			return "", fmt.Errorf("the objects %s reaches exceed one push of %d MiB", tag.Path, vcs.MaxPackBytes>>20)
		}
	}
	if err := pack.Close(); err != nil {
		return "", err
	}
	return push, file.Close()
}

// pushTag publishes a VCS tag through the destination's receive-pack. A tag
// the destination already holds at the same object is accepted unchanged;
// one it holds at another object is refused, since tags are immutable.
func pushTag(ctx context.Context, target agentClient, repository string, tag store.BundleFile, push string) error {
	name, _, _ := vcs.Split(tag.Path)
	body, err := os.Open(push)
	if err != nil {
		return err
	}
	defer body.Close()
	info, err := body.Stat()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target.base+"/vcs/"+repository+"/"+(&url.URL{Path: name}).EscapedPath()+".git/git-receive-pack", body)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	req.Header.Set("Authorization", "Bearer "+target.token)
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	req.Header.Set("Accept", "application/x-git-receive-pack-result")
	response, err := target.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("publishing %s answered HTTP %d", tag.Path, response.StatusCode)
	}
	unpack, refs, err := vcs.ParseReportStatus(io.LimitReader(response.Body, 1<<20))
	switch {
	case err != nil:
		return fmt.Errorf("publishing %s: the destination's status report is unreadable", tag.Path)
	case unpack != "ok":
		return fmt.Errorf("publishing %s: the destination could not unpack its objects: %s", tag.Path, unpack)
	case len(refs) != 1:
		return fmt.Errorf("publishing %s: the destination's status report names %d refs", tag.Path, len(refs))
	case refs[0].Error != "":
		return fmt.Errorf("publishing %s: the destination refused the tag: %s", tag.Path, refs[0].Error)
	}
	return nil
}

func receiptFor(destination string, doc store.BundleDocument) store.Receipt {
	return store.Receipt{Format: store.ReleaseReceiptFormat, Destination: destination, Name: doc.Name, Version: doc.Version, ManifestDigest: doc.ManifestDigest, Files: doc.Files, ImportedAt: time.Now().UTC()}
}
