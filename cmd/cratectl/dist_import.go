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
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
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

// importBundle verifies a release bundle under the trusted key before
// reading any file, checks every file, and publishes them to the mapped
// target repositories only after the whole bundle verifies.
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
	signed := false
	var doc store.BundleDocument
	staged := map[string]string{}
	reader := tar.NewReader(io.LimitReader(input, 64<<30))
	for entries := 0; ; entries++ {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries > 100000 || header.Typeflag != tar.TypeReg {
			return store.BundleDocument{}, errors.New("the bundle is not a well-formed release bundle")
		}
		switch {
		case header.Name == "bundle.json" && document == nil && header.Size <= 16<<20:
			if document, err = io.ReadAll(io.LimitReader(reader, header.Size)); err != nil {
				return store.BundleDocument{}, err
			}
		case header.Name == "bundle.sig.json" && !signed && header.Size <= 64<<10:
			raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
			if err != nil || json.Unmarshal(raw, &envelope) != nil {
				return store.BundleDocument{}, errors.New("unreadable bundle signature")
			}
			signed = true
		case strings.HasPrefix(header.Name, "files/") && document != nil && signed:
			if doc.Format == "" {
				// Verify before reading any file: the signature must cover
				// exactly this bundle document under a trusted key.
				payloadType, payload, _, err := crypt.VerifyDSSE(envelope, []string{string(trusted)})
				if err != nil || payloadType != store.ReleaseBundlePayloadType || string(payload) != string(document) {
					return store.BundleDocument{}, errors.New("the bundle document is not signed by the trusted key")
				}
				if json.Unmarshal(document, &doc) != nil || doc.Format != store.ReleaseBundleFormat {
					return store.BundleDocument{}, errors.New("unsupported bundle document")
				}
			}
			digest := strings.TrimPrefix(header.Name, "files/")
			expected := int64(-1)
			for _, file := range doc.Files {
				if file.SHA256 == digest {
					expected = file.Size
				}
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
	if doc.Format == "" {
		payloadType, payload, _, err := crypt.VerifyDSSE(envelope, []string{string(trusted)})
		if err != nil || payloadType != store.ReleaseBundlePayloadType || string(payload) != string(document) || json.Unmarshal(document, &doc) != nil {
			return store.BundleDocument{}, errors.New("the bundle document is not signed by the trusted key")
		}
	}
	for _, file := range doc.Files {
		if staged[file.SHA256] == "" {
			return store.BundleDocument{}, fmt.Errorf("the bundle is missing %s", file.Path)
		}
		if targets[file.Repository] == "" {
			return store.BundleDocument{}, fmt.Errorf("no --map for source repository %s", file.Repository)
		}
		if path.Clean(file.Path) != file.Path || strings.HasPrefix(file.Path, "/") || strings.HasPrefix(file.Path, "../") {
			return store.BundleDocument{}, errors.New("unsafe file path in the bundle")
		}
	}
	for _, file := range doc.Files {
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
	return doc, nil
}

func receiptFor(destination string, doc store.BundleDocument) store.Receipt {
	return store.Receipt{Format: store.ReleaseReceiptFormat, Destination: destination, Name: doc.Name, Version: doc.Version, ManifestDigest: doc.ManifestDigest, Files: doc.Files, ImportedAt: time.Now().UTC()}
}
