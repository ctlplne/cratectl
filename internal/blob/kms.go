// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Key-encryption keys wrapped by an external key management service
// (ADR 0185). The customer wraps each 256-bit key with their AWS
// KMS-compatible service; cratectl holds only the ciphertext and asks the
// service to unwrap it when it starts. The service audits and can revoke
// every unwrap, and the plaintext keys exist only in cratectl's memory.

// KMSConfig names an AWS KMS-compatible service, the key that wrapped
// cratectl's keys and the credentials that may decrypt with it.
type KMSConfig struct {
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	// KeyID is the wrapping key's ID, ARN, alias name or alias ARN. Every
	// unwrap names it, so a ciphertext under any other key is refused.
	KeyID     string `json:"key_id"`
	AccessKey string `json:"access_key_id"`
	SecretKey string `json:"secret_access_key"`
}

var kmsKeyRule = regexp.MustCompile(`^[A-Za-z0-9:/_-]+$`)

// KMSKeyContext is the encryption context that binds a wrapped key to its
// key ID: a ciphertext wrapped for one ID does not unwrap as another.
const KMSKeyContext = "cratectl-key-id"

// maxKMSResponse bounds a service response.
const maxKMSResponse = 64 << 10

// UnwrapKeys asks the service to decrypt each wrapped key, under the
// encryption context {"cratectl-key-id": ID}. Every key must unwrap to 256
// bits; one that does not fails the whole set, so cratectl never starts with
// part of its keyring.
func UnwrapKeys(ctx context.Context, config KMSConfig, wrapped map[string][]byte, client *http.Client) (map[string][]byte, error) {
	u, err := url.Parse(strings.TrimRight(config.Endpoint, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("the key management endpoint must be an https URL without a path")
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			return nil, errors.New("a plain-HTTP key management service must be on loopback")
		}
	}
	if !regionRule.MatchString(config.Region) || !kmsKeyRule.MatchString(config.KeyID) || len(config.KeyID) > 2048 || config.AccessKey == "" || config.SecretKey == "" ||
		len(config.AccessKey) > 256 || len(config.SecretKey) > 256 {
		return nil, errors.New("the key management service needs a region, the wrapping key's ID or ARN, and credentials")
	}
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	keys := map[string][]byte{}
	for id, blob := range wrapped {
		key, err := kmsDecrypt(ctx, client, u, config, id, blob)
		if err != nil {
			for _, k := range keys {
				clear(k)
			}
			return nil, fmt.Errorf("unwrap key %s: %w", id, err)
		}
		keys[id] = key
	}
	return keys, nil
}

func kmsDecrypt(ctx context.Context, client *http.Client, endpoint *url.URL, config KMSConfig, id string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext) > 6144 {
		return nil, errors.New("a wrapped key must be 1 to 6144 bytes")
	}
	body, _ := json.Marshal(map[string]any{"CiphertextBlob": ciphertext, "KeyId": config.KeyID, "EncryptionContext": map[string]string{KMSKeyContext: id}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String()+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService.Decrypt")
	crypt.SignAWSV4(req, config.AccessKey, config.SecretKey, config.Region, "kms", crypt.Digest(body), time.Now())
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxKMSResponse+1))
	if err != nil || len(raw) > maxKMSResponse {
		return nil, errors.New("the key management service's answer could not be read")
	}
	if response.StatusCode != http.StatusOK {
		var failure struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &failure)
		kind := failure.Type
		if n := strings.LastIndexByte(kind, '#'); n >= 0 {
			kind = kind[n+1:]
		}
		return nil, fmt.Errorf("the key management service refused: %d %s", response.StatusCode, kind)
	}
	var out struct {
		KeyID     string `json:"KeyId"`
		Plaintext string `json:"Plaintext"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("the key management service's answer could not be read")
	}
	key, err := base64.StdEncoding.DecodeString(out.Plaintext)
	clear(raw)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("a wrapped key must unwrap to 256 bits")
	}
	return key, nil
}
