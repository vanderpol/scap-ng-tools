//go:build !cgo

package signing

import (
	"crypto"
	"crypto/x509"
	"errors"
)

// LoadPKCS11Signer is unavailable in a CGO-free build because PKCS#11
// middleware is a native provider. Software certificate signing remains
// available in this build.
func LoadPKCS11Signer(PKCS11Config) (crypto.Signer, []*x509.Certificate, func() error, error) {
	return nil, nil, nil, errors.New("PKCS#11 smart-card signing is unavailable in a CGO-free build; use a CGO-enabled build with native middleware")
}
