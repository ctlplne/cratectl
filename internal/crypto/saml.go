// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// SAMLSigningCertificates parses the base64 DER signing certificates an
// identity provider publishes in its metadata (ADR 0144). Expired
// certificates are skipped; at least one must remain.
func SAMLSigningCertificates(encoded []string, now time.Time) ([]*x509.Certificate, error) {
	out := []*x509.Certificate{}
	for _, e := range encoded {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e), ""))
		if err != nil || len(raw) > 16<<10 {
			continue
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || now.After(cert.NotAfter) {
			continue
		}
		out = append(out, cert)
		if len(out) == 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the identity provider publishes no current signing certificate")
	}
	return out, nil
}
