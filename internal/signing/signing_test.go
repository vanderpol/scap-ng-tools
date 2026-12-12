package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSoftCertificateSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SCAP-NG test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	bundlePath := filepath.Join(dir, "bundle.scapng")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	if err := os.WriteFile(bundlePath, []byte("deterministic bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, certs, err := LoadSoftSigner(keyPath, certPath)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := Sign(bundlePath, signer, certs, "soft-cert")
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Backend != "soft-cert" || envelope.BundleSHA256 == "" {
		t.Fatalf("envelope=%#v", envelope)
	}
	if err := Verify(bundlePath, envelope, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(bundlePath, envelope, nil); err == nil {
		t.Fatal("tampered bundle verified")
	}
}

func TestPKCS11RequiresExplicitCredentials(t *testing.T) {
	if _, _, _, err := LoadPKCS11Signer(PKCS11Config{}); err == nil {
		t.Fatal("expected explicit PKCS#11 credential error")
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestECDSASignAndEnvelopeMutations(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCertificate(t, key, true)
	bundlePath := filepath.Join(dir, "bundle.scapng")
	if err := os.WriteFile(bundlePath, []byte("ecdsa bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := Sign(bundlePath, key, []*x509.Certificate{cert}, "soft-cert")
	if err != nil {
		t.Fatal(err)
	}
	if env.Algorithm != "ECDSA-SHA256" {
		t.Fatalf("algorithm=%q", env.Algorithm)
	}
	if err := Verify(bundlePath, env, nil); err != nil {
		t.Fatal(err)
	}

	tampered := env
	tampered.SignatureBase64 = base64.StdEncoding.EncodeToString([]byte("not an ECDSA signature"))
	if err := Verify(bundlePath, tampered, nil); err == nil {
		t.Fatal("tampered signature verified")
	}
	tampered = env
	tampered.CertificateSHA = []string{"wrong"}
	if err := Verify(bundlePath, tampered, nil); err == nil {
		t.Fatal("tampered certificate fingerprint verified")
	}
	tampered = env
	tampered.Algorithm = "RSA-PKCS1v1.5-SHA256"
	if err := Verify(bundlePath, tampered, nil); err == nil {
		t.Fatal("algorithm mutation verified")
	}
}

func TestTrustedVerificationRequiresExplicitRoot(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCertificate(t, key, true)
	bundlePath := filepath.Join(dir, "bundle.scapng")
	if err := os.WriteFile(bundlePath, []byte("trusted bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := Sign(bundlePath, key, []*x509.Certificate{cert}, "soft-cert")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTrusted(bundlePath, env, []*x509.Certificate{cert}); err != nil {
		t.Fatalf("trusted self-signed certificate rejected: %v", err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other := testCertificate(t, otherKey, true)
	if err := VerifyTrusted(bundlePath, env, []*x509.Certificate{other}); err == nil {
		t.Fatal("untrusted root accepted")
	}
}

func TestSignRejectsCertificateKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCertificate(t, ecdsaKey, false)
	bundlePath := filepath.Join(dir, "bundle.scapng")
	if err := os.WriteFile(bundlePath, []byte("mismatch"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(bundlePath, rsaKey, []*x509.Certificate{cert}, "soft-cert"); err == nil {
		t.Fatal("certificate/key mismatch accepted")
	}
}

func testCertificate(t *testing.T, signer crypto.Signer, ca bool) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "SCAP-NG test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
