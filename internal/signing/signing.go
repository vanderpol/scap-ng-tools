// Package signing signs and verifies detached SCAP-NG bundle envelopes.
// Packaging and signing are intentionally separate operations.
package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

type Envelope struct {
	Format          string   `json:"format"`
	BundleSHA256    string   `json:"bundle_sha256"`
	Hash            string   `json:"hash"`
	Algorithm       string   `json:"algorithm"`
	Backend         string   `json:"backend"`
	SignatureBase64 string   `json:"signature_base64"`
	CertificatesPEM string   `json:"certificates_pem"`
	CertificateSHA  []string `json:"certificate_sha256"`
}

// LoadSoftSigner loads a PKCS#8, RSA, or EC private key and its certificate chain.
func LoadSoftSigner(keyPath, certPath string) (crypto.Signer, []*x509.Certificate, error) {
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, nil, errors.New("private key is not PEM encoded")
	}
	var key any
	if key, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			key, err = x509.ParseECPrivateKey(block.Bytes)
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("private key type %T is not a crypto.Signer", key)
	}
	certs, err := LoadCertificates(certPath)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("at least one signing certificate is required")
	}
	return signer, certs, nil
}

func LoadCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("certificate file contains no CERTIFICATE PEM block")
	}
	return certs, nil
}

func Sign(bundlePath string, signer crypto.Signer, certs []*x509.Certificate, backend string) (Envelope, error) {
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return Envelope{}, err
	}
	if signer == nil {
		return Envelope{}, errors.New("signing requires a signer")
	}
	if len(certs) == 0 {
		return Envelope{}, errors.New("signing requires a certificate chain")
	}
	for i, cert := range certs {
		if cert == nil {
			return Envelope{}, fmt.Errorf("signing certificate chain entry %d is nil", i)
		}
	}
	if !publicKeysEqual(signer.Public(), certs[0].PublicKey) {
		return Envelope{}, errors.New("signer public key does not match signing certificate")
	}
	algorithm := publicAlgorithm(signer.Public())
	if len(algorithm) == 0 || strings.HasPrefix(algorithm, "unsupported:") {
		return Envelope{}, fmt.Errorf("unsupported signing key type %T", signer.Public())
	}
	digest := sha256.Sum256(data)
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return Envelope{}, err
	}
	if len(signature) == 0 {
		return Envelope{}, errors.New("signer returned an empty signature")
	}
	certPEM := bytes.Buffer{}
	fingerprints := make([]string, 0, len(certs))
	for _, cert := range certs {
		_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		fingerprints = append(fingerprints, sha256Hex(cert.Raw))
	}
	return Envelope{Format: "scap-ng-tools/scapng-detached-signature/1", BundleSHA256: sha256Hex(data), Hash: "SHA-256", Algorithm: algorithm, Backend: backend, SignatureBase64: base64.StdEncoding.EncodeToString(signature), CertificatesPEM: certPEM.String(), CertificateSHA: fingerprints}, nil
}

// VerifyOptions controls detached-signature verification. With no trusted
// roots, verification proves only that the embedded certificate mathematically
// verifies the bundle; it does not establish certificate trust.
type VerifyOptions struct {
	TrustedRoots       []*x509.Certificate
	RequireTrustedRoot bool
	VerifyTime         *time.Time
}

// Verify checks the bundle digest, envelope integrity, embedded certificate
// fingerprints, and the detached signature. It intentionally performs no
// trust-root validation.
func Verify(bundlePath string, env Envelope, certs []*x509.Certificate) error {
	return VerifyWithOptions(bundlePath, env, certs, VerifyOptions{})
}

// VerifyTrusted performs Verify plus certificate-chain validation against the
// supplied trust roots. The roots are an explicit caller policy and are never
// inferred from the signed envelope.
func VerifyTrusted(bundlePath string, env Envelope, roots []*x509.Certificate) error {
	if len(roots) == 0 {
		return errors.New("trusted verification requires at least one trust root")
	}
	return VerifyWithOptions(bundlePath, env, nil, VerifyOptions{TrustedRoots: roots, RequireTrustedRoot: true})
}

func VerifyWithOptions(bundlePath string, env Envelope, supplied []*x509.Certificate, options VerifyOptions) error {
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	if env.Format != "scap-ng-tools/scapng-detached-signature/1" {
		return fmt.Errorf("unsupported signature envelope format %q", env.Format)
	}
	if env.Hash != "SHA-256" {
		return fmt.Errorf("unsupported signature hash %q", env.Hash)
	}
	if env.BundleSHA256 != sha256Hex(data) {
		return errors.New("bundle SHA-256 does not match signature envelope")
	}

	embedded, err := parseCertificates([]byte(env.CertificatesPEM))
	if err != nil {
		return err
	}
	certs := embedded
	if len(supplied) > 0 {
		certs = supplied
		if len(embedded) > 0 && !sameCertificateChain(embedded, supplied) {
			return errors.New("supplied certificate chain does not match envelope certificate chain")
		}
	}
	if len(certs) == 0 {
		return errors.New("signature envelope has no certificate")
	}
	if err := validateCertificateFingerprints(env, certs); err != nil {
		return err
	}
	if got := publicAlgorithm(certs[0].PublicKey); got != env.Algorithm {
		return fmt.Errorf("signature algorithm %q does not match certificate key (%s)", env.Algorithm, got)
	}
	if options.RequireTrustedRoot {
		if len(options.TrustedRoots) == 0 {
			return errors.New("trusted verification requires at least one trust root")
		}
		if err := verifyCertificateChain(certs, options); err != nil {
			return err
		}
	}

	digest := sha256.Sum256(data)
	sig, err := base64.StdEncoding.DecodeString(env.SignatureBase64)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sig) == 0 {
		return errors.New("signature is empty")
	}
	switch pub := certs[0].PublicKey.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}
		return nil
	case *ecdsa.PublicKey:
		var pair struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(sig, &pair)
		if err != nil || len(rest) != 0 || pair.R == nil || pair.S == nil {
			if err == nil {
				err = errors.New("invalid ECDSA signature encoding")
			}
			return fmt.Errorf("decode ECDSA signature: %w", err)
		}
		if !ecdsa.Verify(pub, digest[:], pair.R, pair.S) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported certificate key type %T", certs[0].PublicKey)
	}
}

func verifyCertificateChain(certs []*x509.Certificate, options VerifyOptions) error {
	roots := x509.NewCertPool()
	for _, root := range options.TrustedRoots {
		if root == nil {
			return errors.New("trusted root list contains a nil certificate")
		}
		roots.AddCert(root)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		if cert == nil {
			return errors.New("certificate chain contains a nil certificate")
		}
		intermediates.AddCert(cert)
	}
	verify := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if options.VerifyTime != nil {
		verify.CurrentTime = *options.VerifyTime
	}
	if _, err := certs[0].Verify(verify); err != nil {
		return fmt.Errorf("certificate chain is not trusted: %w", err)
	}
	return nil
}

func validateCertificateFingerprints(env Envelope, certs []*x509.Certificate) error {
	if len(env.CertificateSHA) != len(certs) {
		return fmt.Errorf("certificate fingerprint count %d does not match chain length %d", len(env.CertificateSHA), len(certs))
	}
	for i, cert := range certs {
		if cert == nil {
			return fmt.Errorf("certificate chain entry %d is nil", i)
		}
		if got := sha256Hex(cert.Raw); got != env.CertificateSHA[i] {
			return fmt.Errorf("certificate fingerprint mismatch at chain entry %d", i)
		}
	}
	return nil
}

func sameCertificateChain(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil || b[i] == nil || !bytes.Equal(a[i].Raw, b[i].Raw) {
			return false
		}
	}
	return true
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}
			out = append(out, cert)
		}
	}
	return out, nil
}
func sha256Hex(data []byte) string { sum := sha256.Sum256(data); return fmt.Sprintf("%x", sum[:]) }
func publicAlgorithm(pub crypto.PublicKey) string {
	switch pub.(type) {
	case *rsa.PublicKey:
		return "RSA-PKCS1v1.5-SHA256"
	case *ecdsa.PublicKey:
		return "ECDSA-SHA256"
	default:
		return fmt.Sprintf("unsupported:%T", pub)
	}
}
func publicKeysEqual(a, b crypto.PublicKey) bool {
	return bytes.Equal(publicKeyBytes(a), publicKeyBytes(b))
}
func publicKeyBytes(key crypto.PublicKey) []byte {
	data, _ := x509.MarshalPKIXPublicKey(key)
	return data
}
