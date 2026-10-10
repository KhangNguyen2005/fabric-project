# Experimental ML-DSA-44 enrollment signatures

This fork adds ML-DSA-44 (FIPS 204) to the software BCCSP and allows Fabric
enrollment identities to select it through `cryptogen`.

This is a hybrid integration. The enrollment CA and TLS certificates remain
ECDSA. The enrollment certificate carries the ML-DSA-44 transaction-signing
public key in the X.509 `subjectAltPublicKeyInfo` extension (OID 2.5.29.72), so
the CA signature binds that key to the identity. Fabric proposal, endorsement,
envelope, and configuration signatures use ML-DSA-44.

## Certificate support for other PQ variants

`cryptogen` can issue enrollment certificates containing one alternate public
key for any of these pure schemes:

- `mldsa44`, `mldsa65`, `mldsa87`;
- `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-sha2-192s`,
  `slh-dsa-sha2-192f`, `slh-dsa-sha2-256s`, `slh-dsa-sha2-256f`;
- `slh-dsa-shake-128s`, `slh-dsa-shake-128f`, `slh-dsa-shake-192s`,
  `slh-dsa-shake-192f`, `slh-dsa-shake-256s`, `slh-dsa-shake-256f`.

Use a concrete name in `PublicKeyAlgorithm` for nodes or users. Private keys
use variant-specific PEM labels; the existing ML-DSA-44 encoding is unchanged.
CIRCL remains pinned to v1.6.4, which contains all required key APIs.
The shared registry is in `common/crypto/pq/algorithms.go`.

**Only ML-DSA-44 currently has BCCSP operational signing support.** The other
variants can be generated and embedded in certificates, but loading them as
Fabric signing/verifying identities returns an explicit unsupported-provider
error. This milestone does not enable new transaction signature algorithms.

CA keys and signatures stay classical, and every PQ enrollment selection uses
separate ECDSA TLS material. Existing certificates must be reissued to add or
change the extension; editing a signed certificate invalidates its signature.
The extension identifies one variant, not multiple keys or prehash modes.
Malformed or duplicate extensions are rejected without classical fallback.
Administrator algorithm selection and Fabric CA issuance remain unchanged.

## Select ML-DSA-44

Keep the organization CA on ECDSA and select `mldsa44` for peers, orderers, or
users in `crypto-config.yaml`:

```yaml
PeerOrgs:
  - Name: Org1
    Domain: org1.example.com
    EnableNodeOUs: true
    CA:
      PublicKeyAlgorithm: ecdsa
    Template:
      Count: 1
      PublicKeyAlgorithm: mldsa44
    Users:
      Count: 1
      PublicKeyAlgorithm: mldsa44
```

Generate the material with the rebuilt binary:

```text
cryptogen generate --config=crypto-config.yaml --output=crypto-config
```

When `mldsa44` is selected, `cryptogen` still generates ECDSA TLS keys and
certificates. No TLS configuration change is required.

## Deployment requirements

Every peer and orderer that validates an ML-DSA-44 identity must run this fork.
Fabric CLI processes that load an ML-DSA-44 local MSP must also use rebuilt
binaries. A stock binary sees only the conventional certificate key and cannot
verify the ML-DSA signature.

The implementation currently supports:

- software BCCSP key generation, import, persistence, signing, and verification;
- local MSP loading and serialized identity verification;
- `cryptogen` selection for node and user enrollment identities; and
- conventional ECDSA enrollment CAs and TLS identities.

It does not currently support:

- PKCS #11 storage for ML-DSA keys;
- issuing these hybrid enrollment certificates with Fabric CA;
- post-quantum CA certificate signatures or TLS; or
- stock Amazon Managed Blockchain peer/orderer nodes.

ML-DSA-44 public keys are 1,312 bytes and signatures are 2,420 bytes. The
protobuf transaction fields already carry variable-length byte strings, so no
wire-format limit changes are needed. Benchmark the added CPU, bandwidth,
block-size, and storage costs with representative endorsement policies and
transaction rates before production use.

## Focused tests and benchmarks

```text
go test -mod=vendor ./msp ./internal/cryptogen/... ./cmd/cryptogen
go test -mod=vendor -run '^$' ./cmd/peer ./cmd/orderer ./cmd/configtxgen
go test -mod=vendor ./bccsp/sw -run '^$' -bench BenchmarkMLDSA44 -benchmem
```

The last command is run from the companion `fabric-lib-go` fork.
