//go:build cgo

package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/miekg/pkcs11"
)

type tokenSigner struct {
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	public  crypto.PublicKey
}

func (s *tokenSigner) Public() crypto.PublicKey { return s.public }

func (s *tokenSigner) Close() error {
	if s.ctx == nil {
		return nil
	}
	_ = s.ctx.Logout(s.session)
	_ = s.ctx.CloseSession(s.session)
	s.ctx.Destroy()
	s.ctx = nil
	return nil
}

func (s *tokenSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.ctx == nil {
		return nil, errors.New("PKCS#11 signer is closed")
	}
	var mechanism uint
	message := digest
	switch s.public.(type) {
	case *rsa.PublicKey:
		if opts.HashFunc() != crypto.SHA256 {
			return nil, fmt.Errorf("PKCS#11 RSA signer supports SHA-256 only, got %v", opts.HashFunc())
		}
		// CKM_RSA_PKCS expects the DigestInfo wrapper when crypto.Signer
		// receives an already-computed digest.
		message = append([]byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}, digest...)
		mechanism = pkcs11.CKM_RSA_PKCS
	case *ecdsa.PublicKey:
		if opts.HashFunc() != crypto.SHA256 {
			return nil, fmt.Errorf("PKCS#11 ECDSA signer supports SHA-256 only, got %v", opts.HashFunc())
		}
		mechanism = pkcs11.CKM_ECDSA
	default:
		return nil, fmt.Errorf("unsupported PKCS#11 public key type %T", s.public)
	}
	if err := s.ctx.SignInit(s.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}, s.key); err != nil {
		return nil, err
	}
	signature, err := s.ctx.Sign(s.session, message)
	if err != nil {
		return nil, err
	}
	if pub, ok := s.public.(*ecdsa.PublicKey); ok {
		sz := (pub.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*sz {
			return nil, fmt.Errorf("PKCS#11 ECDSA signature length %d, expected %d", len(signature), 2*sz)
		}
		return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(signature[:sz]), new(big.Int).SetBytes(signature[sz:])})
	}
	return signature, nil
}

// LoadPKCS11Signer loads the certificate chain and opens the selected token
// key. Middleware, token policy, and hardware operation remain environment
// qualification concerns; no private key material is exported.
func LoadPKCS11Signer(cfg PKCS11Config) (crypto.Signer, []*x509.Certificate, func() error, error) {
	if cfg.Module == "" || cfg.KeyLabel == "" || cfg.PIN == "" || cfg.CertPath == "" {
		return nil, nil, nil, errors.New("PKCS#11 requires module, key label, PIN, and certificate path")
	}
	certs, err := LoadCertificates(cfg.CertPath)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx := pkcs11.New(cfg.Module)
	if ctx == nil {
		return nil, nil, nil, errors.New("initialize PKCS#11 module failed")
	}
	cleanup := func() error { ctx.Destroy(); return nil }
	if err := ctx.Initialize(); err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	slots, err := ctx.GetSlotList(true)
	if err != nil || len(slots) == 0 {
		cleanup()
		if err == nil {
			err = errors.New("no PKCS#11 token slots available")
		}
		return nil, nil, nil, err
	}
	slot := cfg.Slot
	if slot == 0 {
		slot = slots[0]
	}
	session, err := ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	if err := ctx.Login(session, pkcs11.CKU_USER, cfg.PIN); err != nil {
		_ = ctx.CloseSession(session)
		cleanup()
		return nil, nil, nil, err
	}
	if err := ctx.FindObjectsInit(session, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_LABEL, cfg.KeyLabel)}); err != nil {
		_ = ctx.CloseSession(session)
		cleanup()
		return nil, nil, nil, err
	}
	objects, _, err := ctx.FindObjects(session, 2)
	_ = ctx.FindObjectsFinal(session)
	if err != nil || len(objects) != 1 {
		_ = ctx.CloseSession(session)
		cleanup()
		if err == nil {
			err = fmt.Errorf("expected one PKCS#11 private key labeled %q, got %d", cfg.KeyLabel, len(objects))
		}
		return nil, nil, nil, err
	}
	pub := certs[0].PublicKey
	signer := &tokenSigner{ctx: ctx, session: session, key: objects[0], public: pub}
	return signer, certs, signer.Close, nil
}
