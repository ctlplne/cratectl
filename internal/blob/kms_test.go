// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeKMS answers Decrypt as an AWS KMS-compatible service would: a wrapped
// key unwraps only under its own key ID's encryption context and the
// configured wrapping key.
type fakeKMS struct {
	mu       sync.Mutex
	requests []map[string]any
	headers  []http.Header
	answer   func(id string) (int, string)
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &body)
	f.mu.Lock()
	f.requests = append(f.requests, body)
	f.headers = append(f.headers, r.Header.Clone())
	f.mu.Unlock()
	encryption, _ := body["EncryptionContext"].(map[string]any)
	id, _ := encryption[KMSKeyContext].(string)
	code, answer := f.answer(id)
	w.WriteHeader(code)
	io.WriteString(w, answer)
}

func kmsPlaintext(id string) []byte { return bytes.Repeat([]byte(id[:1]), 32) }

func kmsTestConfig(endpoint string) KMSConfig {
	return KMSConfig{Endpoint: endpoint, Region: "us-east-1", KeyID: "arn:aws:kms:us-east-1:111122223333:key/a53a21fa", AccessKey: "cratectl-test-access", SecretKey: "cratectl-test-secret"}
}

func TestUnwrapKeysAsksTheServiceForEachKey(t *testing.T) {
	f := &fakeKMS{answer: func(id string) (int, string) {
		return 200, `{"KeyId":"arn:aws:kms:us-east-1:111122223333:key/a53a21fa","Plaintext":"` + base64.StdEncoding.EncodeToString(kmsPlaintext(id)) + `","EncryptionAlgorithm":"SYMMETRIC_DEFAULT"}`
	}}
	server := httptest.NewServer(f)
	defer server.Close()
	wrapped := map[string][]byte{"k1": []byte("wrapped-one"), "x2": []byte("wrapped-two")}
	keys, err := UnwrapKeys(context.Background(), kmsTestConfig(server.URL), wrapped, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !bytes.Equal(keys["k1"], kmsPlaintext("k1")) || !bytes.Equal(keys["x2"], kmsPlaintext("x2")) {
		t.Fatal("unwrapped keys", keys)
	}
	if len(f.requests) != 2 {
		t.Fatal("requests", len(f.requests))
	}
	for i, body := range f.requests {
		encryption := body["EncryptionContext"].(map[string]any)
		id := encryption[KMSKeyContext].(string)
		blob, _ := base64.StdEncoding.DecodeString(body["CiphertextBlob"].(string))
		if !bytes.Equal(blob, wrapped[id]) || body["KeyId"] != kmsTestConfig("").KeyID || len(encryption) != 1 {
			t.Fatal("request body", body)
		}
		h := f.headers[i]
		if h.Get("X-Amz-Target") != "TrentService.Decrypt" || h.Get("Content-Type") != "application/x-amz-json-1.1" ||
			!strings.HasPrefix(h.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=cratectl-test-access/") || !strings.Contains(h.Get("Authorization"), "/us-east-1/kms/aws4_request") ||
			!strings.Contains(h.Get("Authorization"), "x-amz-target") {
			t.Fatal("request headers", h)
		}
	}
}

func TestUnwrapKeysRefusesPartialOrMalformedAnswers(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(id string) (int, string)
		want   string
	}{
		{"disabled key", func(id string) (int, string) {
			if id == "k2" {
				return 400, `{"__type":"DisabledException","message":"arn:aws:kms:us-east-1:111122223333:key/a53a21fa is disabled."}`
			}
			return 200, `{"Plaintext":"` + base64.StdEncoding.EncodeToString(kmsPlaintext(id)) + `"}`
		}, "refused: 400 DisabledException"},
		{"namespaced error", func(string) (int, string) {
			return 400, `{"__type":"com.amazonaws.kms#InvalidCiphertextException"}`
		}, "refused: 400 InvalidCiphertextException"},
		{"short key", func(string) (int, string) {
			return 200, `{"Plaintext":"` + base64.StdEncoding.EncodeToString(make([]byte, 16)) + `"}`
		}, "256 bits"},
		{"not base64", func(string) (int, string) { return 200, `{"Plaintext":"%%%"}` }, "256 bits"},
		{"not JSON", func(string) (int, string) { return 200, `<html>` }, "could not be read"},
		{"oversized", func(string) (int, string) {
			return 200, `{"Plaintext":"` + strings.Repeat("A", maxKMSResponse) + `"}`
		}, "could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := httptest.NewServer(&fakeKMS{answer: c.answer})
			defer server.Close()
			keys, err := UnwrapKeys(context.Background(), kmsTestConfig(server.URL), map[string][]byte{"k1": []byte("a"), "k2": []byte("b")}, server.Client())
			if err == nil || keys != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatal("want", c.want, "got", keys, err)
			}
		})
	}
}

func TestUnwrapKeysValidatesItsConfiguration(t *testing.T) {
	good := kmsTestConfig("https://kms.us-east-1.amazonaws.com")
	for name, change := range map[string]func(*KMSConfig){
		"plain HTTP off loopback": func(c *KMSConfig) { c.Endpoint = "http://kms.example.com" },
		"path":                    func(c *KMSConfig) { c.Endpoint = "https://kms.example.com/kms" },
		"user info":               func(c *KMSConfig) { c.Endpoint = "https://user@kms.example.com" },
		"query":                   func(c *KMSConfig) { c.Endpoint = "https://kms.example.com?x=1" },
		"other scheme":            func(c *KMSConfig) { c.Endpoint = "ftp://kms.example.com" },
		"region":                  func(c *KMSConfig) { c.Region = "US East" },
		"no key":                  func(c *KMSConfig) { c.KeyID = "" },
		"key spelling":            func(c *KMSConfig) { c.KeyID = "alias/with space" },
		"long key":                func(c *KMSConfig) { c.KeyID = "alias/" + strings.Repeat("k", 2043) },
		"no access key":           func(c *KMSConfig) { c.AccessKey = "" },
		"no secret":               func(c *KMSConfig) { c.SecretKey = "" },
		"long secret":             func(c *KMSConfig) { c.SecretKey = strings.Repeat("s", 257) },
	} {
		c := good
		change(&c)
		if _, err := UnwrapKeys(context.Background(), c, map[string][]byte{"k1": []byte("a")}, nil); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for name, ciphertext := range map[string][]byte{"empty": nil, "oversized": make([]byte, 6145)} {
		server := httptest.NewServer(&fakeKMS{answer: func(string) (int, string) { return 500, "" }})
		_, err := UnwrapKeys(context.Background(), kmsTestConfig(server.URL), map[string][]byte{"k1": ciphertext}, server.Client())
		server.Close()
		if err == nil || !strings.Contains(err.Error(), "1 to 6144 bytes") {
			t.Fatal("accepted a", name, "wrapped key", err)
		}
	}
}
