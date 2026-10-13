# Experimental PQ enrollment signatures

This fork supports all three ML-DSA and twelve SLH-DSA pure variants in software
BCCSP and allows enrollment identities to select them through `cryptogen`.

This is a hybrid integration. The enrollment CA and TLS certificates remain
ECDSA. The enrollment certificate carries the selected PQ transaction-signing
public key in the X.509 `subjectAltPublicKeyInfo` extension (OID 2.5.29.72), so
the CA signature binds that key to the identity. Fabric proposal, endorsement,
envelope, and configuration signatures made through these MSP identities use the selected PQ scheme.

## Supported PQ variants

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
The shared registry is in `fabric-lib-go/bccsp/pq/algorithms.go`;
`common/crypto/pq` forwards to it.

All 15 variants support BCCSP key generation, raw key import, file persistence,
signing, verification, and MSP identity loading. `PQKeyGenOpts`,
`PQPublicKeyImportOpts`, and `PQPrivateKeyImportOpts` select a variant using
`Scheme`. Existing MLDSA44 options and stored keys remain compatible.

Pure signatures use the full message and an empty context. Generic PQ options
reject nonzero hash options. New key identifiers include the algorithm name to
distinguish SLH-DSA variants; MLDSA44 retains its legacy identifier.
MSP rejects private keys that disagree with the enrollment certificate.

The discovery CLI signer and the asset-transfer-basic Go Gateway sample also
load PQ enrollment keys and sign full messages. The Gateway sample selects
`hash.NONE` for PQ and Ed25519, retaining SHA-256 for ECDSA. Other Gateway
applications must adopt equivalent key loading and hash selection.

BFT cluster authentication verifies full messages with the configured PQ key;
ECDSA authentication retains SHA-256. BFT membership comparisons use the PQ
algorithm and key when the extension is present, including after certificate
renewal. TLS transport and its session-binding mechanism remain unchanged.
Mandatory PQ enforcement and HSM support remain separate work.

CA keys and signatures stay classical, and every PQ enrollment selection uses
separate ECDSA TLS material. Existing certificates must be reissued to add or
change the extension; editing a signed certificate invalidates its signature.
The extension identifies one variant, not multiple keys or prehash modes.
Malformed or duplicate extensions are rejected without classical fallback.
Fabric CA issuance remains separate work.

## Optional liboqs Falcon backend

Falcon-512, Falcon-1024, Falcon-padded-512 and Falcon-padded-1024 use the same
certificate, BCCSP, MSP, cryptogen, discovery, Gateway sample, and BFT paths in
`liboqs`-tagged builds. See [Falcon build and encoding instructions](falcon_signatures.md)
for the native dependency, experimental OIDs, and versioned private-key format.

## Administrator enrollment keys

Set `Admin.PublicKeyAlgorithm` independently in each peer or orderer organization:

```yaml
Admin:
  PublicKeyAlgorithm: mldsa65
```

It accepts the same algorithms as node/user enrollment keys and defaults to
ECDSA when omitted. The CA remains classical. Both NodeOU-based administrators
and explicit `admincerts` receive the selected key. `cryptogen extend` preserves
existing administrator identities; changing this setting does not rotate their
keys or update an existing channel's administrator policy.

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
    Admin:
      PublicKeyAlgorithm: mldsa44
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

Every peer and orderer that validates a PQ identity must run this fork.
Fabric CLI processes that load a PQ local MSP must also use rebuilt
binaries. A stock binary sees only the conventional certificate key and cannot
verify the PQ signature.

The implementation currently supports:

- software BCCSP key generation, import, persistence, signing, and verification;
- local MSP loading and serialized identity verification;
- `cryptogen` selection for node and user enrollment identities; and
- conventional ECDSA enrollment CAs and TLS identities.

It does not currently support:

- PKCS #11 storage for PQ keys;
- issuing these hybrid enrollment certificates with Fabric CA;
- post-quantum CA certificate signatures or TLS; or
- stock Amazon Managed Blockchain peer/orderer nodes.

ML-DSA-44 public keys are 1,312 bytes and signatures are 2,420 bytes. The
protobuf transaction fields already carry variable-length byte strings, so no
wire-format limit changes are needed. Benchmark the added CPU, bandwidth,
block-size, and storage costs with representative endorsement policies and
transaction rates before production use.

## Follow-up TODOs

- [ ] Replace deprecated `x509.EncryptPEMBlock` for new key files with
  authenticated encryption and password-based key derivation. Keep legacy
  decryption for migration; test wrong passwords, tampering, and key reloads.
- [ ] Remove legacy MLDSA44-specific adapters, options, and special cases once
  callers use the shared PQ implementation. Preserve existing certificate/key
  encodings and SKIs, or provide an explicit migration before removing them;
  retain compatibility tests and move benchmarks to the shared implementation.

## Focused tests and benchmarks

```text
go test -mod=vendor ./msp ./internal/cryptogen/... ./cmd/cryptogen ./cmd/common/signer
go test -mod=vendor ./orderer/common/cluster -run 'TestPQClusterAuthentication|TestCompareCertPublicKeys'
go test -mod=vendor -run '^$' ./cmd/peer ./cmd/orderer ./cmd/configtxgen
go test -mod=mod ./bccsp/sw -run '^$' -bench BenchmarkMLDSA44 -benchmem
```

The last command is run from the companion `fabric-lib-go` fork.

## Working with the library clone

Fabric's `go.mod` points to `../fabric-lib-go`. Keep the two repositories beside
each other. After library edits, run `go mod vendor` from Fabric to refresh the
vendored build. Run library tests from Fabric with
`go test -mod=mod github.com/hyperledger/fabric-lib-go/bccsp/...`.
Before sharing a standalone build, commit and publish the library changes, pin
that fork revision in the replacement, then regenerate vendor. Library source
and tests must be committed in the library repository separately from Fabric.

The Go Gateway sample has a separate module in
`fabric-samples/asset-transfer-basic/application-gateway-go`. It also references
the sibling library clone; pin its replacement to the same published library
revision before sharing. Its `go test ./...` runs offline signing tests; the
existing transaction load test remains opt-in and requires a running network.
