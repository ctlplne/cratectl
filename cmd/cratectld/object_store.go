// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// loadObjectStore reads the private object store configuration that
// cratectld serve and cratectld worker share: the bucket, its credentials
// and the keyring sealing its copies, with keys from files or unwrapped
// through a key management service (ADR 0185). It checks the bucket is
// reachable before answering.
func loadObjectStore(ctx context.Context, path string) (*blob.S3, *crypt.Keyring, error) {
	data, err := configfile.ReadBytes(path, 16<<10, true)
	if err != nil {
		return nil, nil, errors.New("private regular object store configuration file within 16 KiB required")
	}
	var config struct {
		blob.S3Config
		Encryption *struct {
			Current  string            `json:"current_key_id"`
			KeyFiles map[string]string `json:"key_files"`
			// Keys a customer's AWS KMS-compatible service wrapped,
			// unwrapped through it at startup (ADR 0185).
			KMS             *blob.KMSConfig   `json:"kms"`
			WrappedKeyFiles map[string]string `json:"wrapped_key_files"`
		} `json:"encryption"`
	}
	err = json.Unmarshal(data, &config)
	clear(data)
	if err != nil {
		return nil, nil, errors.New("invalid object store configuration JSON")
	}
	var sealing *crypt.Keyring
	if config.Encryption != nil {
		sealing = &crypt.Keyring{Current: config.Encryption.Current, Keys: map[string][]byte{}}
		for id, file := range config.Encryption.KeyFiles {
			raw, err := configfile.ReadBytes(file, 128, true)
			if err != nil {
				return nil, nil, errors.New("each encryption key must be a private regular file")
			}
			key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
			clear(raw)
			if err != nil || len(key) != 32 {
				return nil, nil, errors.New("each encryption key file must hold 64 hexadecimal characters (256 bits)")
			}
			sealing.Keys[id] = key
		}
		if (config.Encryption.KMS == nil) != (len(config.Encryption.WrappedKeyFiles) == 0) {
			return nil, nil, errors.New("wrapped encryption keys need a key management service, and a key management service needs wrapped keys")
		}
		if config.Encryption.KMS != nil {
			wrapped := map[string][]byte{}
			for id, file := range config.Encryption.WrappedKeyFiles {
				raw, err := configfile.ReadBytes(file, 16<<10, true)
				if err != nil {
					return nil, nil, errors.New("each wrapped encryption key must be a private regular file")
				}
				ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
				if err != nil || sealing.Keys[id] != nil {
					return nil, nil, errors.New("each wrapped key file must hold its key management service's base64 ciphertext, under a key ID no key file uses")
				}
				wrapped[id] = ciphertext
			}
			unwrapped, err := blob.UnwrapKeys(ctx, *config.Encryption.KMS, wrapped, nil)
			if err != nil {
				return nil, nil, err
			}
			for id, key := range unwrapped {
				sealing.Keys[id] = key
			}
		}
		if !sealing.Valid() {
			return nil, nil, errors.New("encryption needs a current_key_id among key_files or wrapped_key_files, and key IDs of 1-64 letters, digits, '.', '_' or '-'")
		}
	}
	remote, err := blob.NewS3(config.S3Config, nil)
	if err != nil {
		return nil, nil, err
	}
	if _, err := remote.Head(ctx, config.Prefix+"cratectl-reachability-check"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("object store unreachable: %w", err)
	}
	if err := remote.CheckBucket(ctx); err != nil {
		return nil, nil, err
	}
	return remote, sealing, nil
}

// tendBucket gives up the uploads that killed processes left in the bucket, at the
// start and every six hours (ADR 0268).
func tendBucket(ctx context.Context, remote *blob.S3) {
	for {
		sweep, stop := context.WithTimeout(ctx, 10*time.Minute)
		n, err := remote.AbandonUploads(sweep, time.Now().Add(-blob.AbandonAfter))
		stop()
		if n > 0 {
			fmt.Fprintln(os.Stderr, "object store: gave up", n, "unfinished uploads that stopped processes had left")
		}
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "object store: unfinished uploads could not be looked for:", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}
