package signing

// PKCS11Config selects a private key on a PKCS#11 token. PINs are supplied at
// runtime and are intentionally not part of this configuration's JSON or any
// detached signature envelope.
type PKCS11Config struct {
	Module   string
	Slot     uint
	KeyLabel string
	PIN      string
	CertPath string
}
