// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// Encrypted SAML assertions (ADR 0144). An identity provider encrypts an
// assertion to the certificate in cratectl's SP metadata; gosaml2 decrypts it
// with the operator's key. Before that, samlEncryption reads the response's
// encryption algorithms and refuses those that are unsafe (RSA PKCS#1 v1.5
// key transport, Triple DES) or that gosaml2 would decrypt incorrectly
// (RSA-OAEP whose digest or mask function is not SHA-1).
const (
	samlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"
	xmlencNamespace        = "http://www.w3.org/2001/04/xmlenc#"
	xmlenc11Namespace      = "http://www.w3.org/2009/xmlenc11#"
	xmldsigNamespace       = "http://www.w3.org/2000/09/xmldsig#"
)

var samlDataEncryption = map[string]bool{
	xmlenc11Namespace + "aes128-gcm": true, xmlenc11Namespace + "aes192-gcm": true, xmlenc11Namespace + "aes256-gcm": true,
	xmlencNamespace + "aes128-cbc": true, xmlencNamespace + "aes256-cbc": true,
}

var samlKeyTransport = map[string]bool{xmlencNamespace + "rsa-oaep-mgf1p": true, xmlenc11Namespace + "rsa-oaep": true}

var errSAMLEncryption = errors.New("unsupported assertion encryption")

// samlEncryption reports whether a base64 SAMLResponse carries an encrypted
// assertion and whether it carries a plaintext one, refusing encryption
// algorithms outside the supported set.
func samlEncryption(encoded string) (encrypted, plaintext bool, err error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false, false, errSAMLEncryption
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var stack []xml.Name
	for tokens := 0; ; tokens++ {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || tokens > 200000 || len(stack) > 64 {
			return false, false, errSAMLEncryption
		}
		switch t := token.(type) {
		case xml.StartElement:
			parent := xml.Name{}
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			grandparent := xml.Name{}
			if len(stack) > 1 {
				grandparent = stack[len(stack)-2]
			}
			algorithm := ""
			for _, a := range t.Attr {
				if a.Name.Local == "Algorithm" && a.Name.Space == "" {
					algorithm = strings.TrimSpace(a.Value)
				}
			}
			switch {
			case t.Name.Space == samlAssertionNamespace && t.Name.Local == "Assertion":
				plaintext = true
			case t.Name.Space == samlAssertionNamespace && t.Name.Local == "EncryptedAssertion":
				encrypted = true
			case t.Name.Space == xmlencNamespace && t.Name.Local == "EncryptionMethod" && parent.Local == "EncryptedData":
				if !samlDataEncryption[algorithm] {
					return false, false, errSAMLEncryption
				}
			case t.Name.Space == xmlencNamespace && t.Name.Local == "EncryptionMethod" && parent.Local == "EncryptedKey":
				if !samlKeyTransport[algorithm] {
					return false, false, errSAMLEncryption
				}
			case t.Name.Space == xmldsigNamespace && t.Name.Local == "DigestMethod" && parent.Local == "EncryptionMethod" && grandparent.Local == "EncryptedKey":
				if algorithm != xmldsigNamespace+"sha1" {
					return false, false, errSAMLEncryption
				}
			case t.Name.Space == xmlenc11Namespace && t.Name.Local == "MGF":
				if algorithm != xmlenc11Namespace+"mgf1sha1" {
					return false, false, errSAMLEncryption
				}
			}
			stack = append(stack, t.Name)
		case xml.EndElement:
			if len(stack) == 0 {
				return false, false, errSAMLEncryption
			}
			stack = stack[:len(stack)-1]
		}
	}
	return encrypted, plaintext, nil
}
