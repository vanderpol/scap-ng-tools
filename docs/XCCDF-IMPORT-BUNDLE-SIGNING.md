# XCCDF import, SCAP-NG bundling, and signing boundaries

These are separate command boundaries consumed by Assessment Studio. None of
these commands evaluates a check or fabricates compliance results.

## Standalone XCCDF 1.2 import

`scapng-import-xccdf` admits exactly one standalone XCCDF 1.2 `Benchmark` XML.
It preserves source Benchmark/Group/Profile/Value/Rule identity and metadata
through the compatibility sidecar. Manual `<check-content>` and OCIL checks
become manual Assessments; executable automation is emitted only when an
explicitly supplied, schema-qualified source graph is available.

```sh
go run ./cmd/scapng-import-xccdf \
  --input /path/to/manual-stig-xccdf.xml \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --source-root /path/to/referenced-components \
  --output /tmp/stig-import
```

The command writes the normal conversion output plus `xccdf-import.json`,
which records the source hash, Benchmark ID, profile digest, and the explicit
manual-automation boundary. A SCAP datastream or ZIP is rejected by this
entrypoint rather than silently treated as standalone XCCDF.

## Deterministic SCAP-NG bundle creation

`scapng-bundle` is packaging only. It requires a converted or normalized authoring tree and an exact pinned schema profile for
SCAP-NG 0.4.1. The compiler validates every emitted document and refuses
incomplete reference closure; conversion qualification remains a separate gate.
It writes a deterministic `.scapng` ZIP and embeds the RI-required `manifest.json` with
sorted member paths and SHA-256 hashes. The converter `run.json` retains the
complete canonical schema-family digest (`schema_family_sha256`, also emitted
as `flat_schema_family_sha256`). The bundle manifest's `schema_family_sha256`
is deliberately the narrower `assessment_execution_family_sha256` required by
the RI boundary, and records both the execution family and closure explicitly.
The package adapter rejects missing, conflicting, or scope-substituted digests;
the two scopes must never be treated as interchangeable.

```sh
go run ./cmd/scapng-bundle \
  --input /tmp/stig-import \
  --schema-root /path/to/scap-ng/schema \
  --pin-file /path/to/canonical-schema-pin.json \
  --output /tmp/stig-import.scapng
```

Schema/profile validation, source provenance, RI execution, and release
qualification remain separate gates.

## Detached signing and verification

`scapng-sign` never modifies the bundle. It supports a PEM software private key
and certificate chain, or a PKCS#11 smart-card private key selected by module,
slot, and label. PKCS#11 PINs are read from an environment variable and are not
stored in the detached envelope.

```sh
# software certificate
scapng-sign --bundle content.scapng --key signer-key.pem \
  --cert signer-chain.pem --output content.scapng.sig.json

# PKCS#11 smart card
SCAPNG_PKCS11_PIN='...' scapng-sign --bundle content.scapng \
  --pkcs11-module /path/to/vendor-pkcs11.so \
  --pkcs11-key-label 'SCAP-NG signing key' --cert signer-chain.pem \
  --output content.scapng.sig.json

# Mathematical verification only (does not establish signer trust)
scapng-verify --bundle content.scapng --signature content.scapng.sig.json

# Verification plus explicit certificate-chain trust
scapng-verify --bundle content.scapng --signature content.scapng.sig.json \
  --trust-root /path/to/approved-root.pem
```

The envelope is detached and records the bundle SHA-256, signature algorithm,
backend, and certificate-chain fingerprints. Verification without
`--trust-root` proves only that the embedded certificate mathematically signed
this bundle; it is not a trusted-signatory decision. Trust roots must be
supplied by the deployment policy and are never inferred from the envelope.
PKCS#11 code is isolated behind the CGO build boundary: CGO-free builds retain
software signing but fail explicitly when smart-card signing is requested.
Hardware-token operation still requires qualification against the target
smart-card middleware and trusted certificate policy; a successful signature
is not a content or RI release qualification.

## Provenance and privacy boundary

The bundle preserves converter provenance rather than rewriting it. If
`run.json` or a sidecar contains an absolute source path, that path may be
included in the archive. Treat generated output as provenance-bearing content;
use a controlled workspace when paths are sensitive. A future redaction mode
must be an explicit, separately versioned operation because silently changing
source linkages would weaken auditability.
