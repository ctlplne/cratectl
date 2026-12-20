// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/x509"
	"errors"
	"time"
)

// ErrTimestamp reports an RFC 3161 time-stamp token that is malformed, does
// not stamp the given bytes, or was not issued by a trusted authority.
var ErrTimestamp = errors.New("RFC 3161 time-stamp token does not verify under a trusted authority")

// VerifyRFC3161Timestamp verifies an RFC 3161 time-stamp token, or a
// response carrying one, over message under PEM roots of time-stamping
// authorities, and returns the token's time. It applies verifyTimestamp's
// rules to one authority without a validity window. The token's one signer
// is a certificate the token embeds, whose extended key usage is critical
// and only time stamping, and which chains at the token's time to one of the
// roots.
func VerifyRFC3161Timestamp(token, message []byte, roots []string) (time.Time, error) {
	if len(roots) == 0 {
		return time.Time{}, ErrTimestamp
	}
	pool, err := ParseTrustedCertificates(roots)
	if err != nil {
		return time.Time{}, ErrTimestamp
	}
	authorities := &SigstoreTrustedRoot{timestamps: []sigstoreTimestampAuthority{{roots: pool, intermediates: x509.NewCertPool()}}}
	at, ok := authorities.verifyTimestamp(token, message)
	if !ok {
		return time.Time{}, ErrTimestamp
	}
	return at, nil
}
