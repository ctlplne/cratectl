//go:build integration && jetbrains_ide

// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// GalleryFixtureTLS accepts only the isolated client's test certificate.
// The fixture trusts neither system roots nor any unauthenticated request.
func GalleryFixtureTLS(local LocalTLS, client []byte) (*tls.Config, error) {
	config, err := ServerTLS(local)
	if err != nil {
		return nil, err
	}
	config.ClientCAs = x509.NewCertPool()
	if !config.ClientCAs.AppendCertsFromPEM(client) {
		return nil, errors.New("invalid gallery client certificate")
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	return config, nil
}
