// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func samlResponse(body string) string {
	return base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:Signature><ds:SignedInfo><ds:Reference><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></ds:Reference></ds:SignedInfo></ds:Signature>` +
		body + `</samlp:Response>`))
}

func encryptedAssertion(data, key, keyParameters string) string {
	return `<saml:EncryptedAssertion><xenc:EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element">` +
		`<xenc:EncryptionMethod Algorithm="` + data + `"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + key + `">` + keyParameters +
		`</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`
}

func TestSAMLEncryptionAdmitsOnlySupportedAlgorithms(t *testing.T) {
	const gcm, cbc, triple = "http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2001/04/xmlenc#aes128-cbc", "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
	const mgf1p, oaep11, pkcs1 = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep", "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	sha1 := `<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>`
	for name, c := range map[string]struct {
		response             string
		encrypted, plaintext bool
	}{
		"plaintext":                        {samlResponse(`<saml:Assertion ID="a"/>`), false, true},
		"Keycloak's GCM and OAEP":          {samlResponse(encryptedAssertion(gcm, mgf1p, sha1)), true, false},
		"CBC and default digest":           {samlResponse(encryptedAssertion(cbc, mgf1p, "")), true, false},
		"xmlenc 1.1 OAEP with SHA-1 masks": {samlResponse(encryptedAssertion(gcm, oaep11, sha1+`<xenc11:MGF Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>`)), true, false},
		"both forms":                       {samlResponse(`<saml:Assertion ID="a"/>` + encryptedAssertion(gcm, mgf1p, sha1)), true, true},
	} {
		encrypted, plaintext, err := samlEncryption(c.response)
		if err != nil || encrypted != c.encrypted || plaintext != c.plaintext {
			t.Error(name, encrypted, plaintext, err)
		}
	}
	for name, response := range map[string]string{
		"RSA PKCS#1 v1.5 key transport": samlResponse(encryptedAssertion(gcm, pkcs1, "")),
		"Triple DES":                    samlResponse(encryptedAssertion(triple, mgf1p, sha1)),
		"SHA-256 OAEP digest":           samlResponse(encryptedAssertion(gcm, mgf1p, `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`)),
		"SHA-256 mask function":         samlResponse(encryptedAssertion(gcm, oaep11, sha1+`<xenc11:MGF Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>`)),
		"no data algorithm":             samlResponse(encryptedAssertion("", mgf1p, sha1)),
		"not base64":                    "%%%",
		"not XML":                       base64.StdEncoding.EncodeToString([]byte("<samlp:Response>")),
		"too deep":                      samlResponse(strings.Repeat("<x>", 70) + strings.Repeat("</x>", 70)),
	} {
		if _, _, err := samlEncryption(response); err == nil {
			t.Error("admitted", name)
		}
	}
}
