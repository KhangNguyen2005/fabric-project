# Experimental ML-DSA-44 enrollment signatures

This fork adds ML-DSA-44 (FIPS 204) to the software BCCSP and allows Fabric
enrollment identities to select it through `cryptogen`.

This is a hybrid integration. The enrollment CA and TLS certificates remain
ECDSA. The enrollment certificate carries the ML-DSA-44 transaction-signing
public key in the X.509 `subjectAltPublicKeyInfo` extension (OID 2.5.29.72), so
the CA signature binds that key to the identity. Fabric proposal, endorsement,
envelope, and configuration signatures use ML-DSA-44.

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
