# Falcon enrollment signatures with liboqs

Falcon uses the same alternate-public-key certificates and software BCCSP/MSP
workflow as the CIRCL algorithms. Enrollment CAs and TLS stay classical.
The discovery CLI, Go Gateway sample, and BFT cluster authentication use the
shared backend. Every participant verifying a Falcon identity needs a
Falcon-enabled binary.

## Algorithms and encodings

Build with `CGO_ENABLED=1` and the `liboqs` tag to add these four algorithms:

| Configuration name | OQS experimental OID | Public key bytes | Signature bytes |
| --- | --- | --- | --- |
| `falcon-512` | `1.3.9999.3.11` | 897 | variable, at most 752 |
| `falcon-1024` | `1.3.9999.3.14` | 1793 | variable, at most 1462 |
| `falcon-padded-512` | `1.3.9999.3.16` | 897 | 666 |
| `falcon-padded-1024` | `1.3.9999.3.19` | 1793 | 1280 |

The integration is tested with liboqs 0.15.0. The identifiers follow the
[OQS registry](https://github.com/open-quantum-safe/oqs-provider/blob/main/oqs-template/generate.yml).
These are experimental Falcon encodings, not a claim of FN-DSA conformance.
Ordinary and padded variants are distinct algorithms: do not relabel their keys.

For example, within a peer or orderer organization:

```yaml
CA:
  PublicKeyAlgorithm: ecdsa
Admin:
  PublicKeyAlgorithm: falcon-512
Template:
  Count: 1
  PublicKeyAlgorithm: falcon-512
Users:
  Count: 1
  PublicKeyAlgorithm: falcon-512
```

The certificate extension stores the exact algorithm OID and raw public key,
with absent parameters. Falcon private PEM blocks contain this project's
versioned key-pair encoding: `FPQ`, version byte `1`, variant byte, liboqs secret
key, then public key. Variant bytes `1..4` follow the table's order. Native secret
keys are 1281 bytes (512) or 2305 bytes (1024); stored payloads are 2183 or 4103
bytes. This is not PKCS#8 or a bare liboqs secret key.

Both keys are needed because liboqs has no public-key derivation API. Import
checks the encoding and verifies a test signature before accepting the pair.
Identifiers include the canonical algorithm name and public key, so padded and
ordinary variants cannot overwrite each other's keystore entries.

Signing uses complete messages, no prehash, and no context string. liboqs uses
its system RNG; a caller-supplied Go randomness reader is not installed globally.
Deterministic seeded key generation is unavailable: `SeedSize()` returns zero
and `DeriveKey()` panics with an explicit unsupported-operation message. Use
`GenerateKey()` instead. Existing CIRCL key formats and identifiers are unchanged.

## Build on Linux

Install a C compiler, Make, CMake, pkg-config, curl, tar, and sha256sum. The helper
builds a checksum-pinned liboqs release with just the four Falcon variants. It
links statically and disables the optional OpenSSL dependency.

From `fabric-project`:

```sh
make native-pq
make test-pq
```

This installs liboqs under ignored `build/liboqs`, sets the C compiler lookup
path, enables CGO and the `liboqs` tag, and forces a rebuild of the binaries.
To reuse an existing installation, pass `LIBOQS_PREFIX=/absolute/install/path`.
For offline setup, set `LIBOQS_ARCHIVE` to the downloaded release tarball;
the helper still checks its checksum. The C source is downloaded during setup,
not stored in Go's vendor directory.

The checked-in vendor tree contains the Go adapter. Refresh it with
`go mod vendor` after updating the library dependency; a fresh clone can build
from that tree without a sibling library checkout. See
[publishing the PQ changes](pq_contributing.md) before changing dependency pins.

All native Fabric executables are written to `build/bin`. Do not omit the tag
when rebuilding or you will produce CIRCL-only binaries again. Untagged builds
need no liboqs installation and reject Falcon certificates rather than falling
back to their classical placeholder keys. A `liboqs` build with CGO disabled
fails at compilation. The native library must enable all four Falcon variants.

Test the library and Fabric with the same environment:

```sh
export CGO_ENABLED=1
export PKG_CONFIG_PATH="$PWD/build/liboqs/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
cd ../fabric-lib-go
go test -tags liboqs ./bccsp/...
cd ../fabric-project
go test -tags liboqs -mod=vendor ./msp ./internal/cryptogen/... ./cmd/cryptogen ./cmd/common/signer
go test -tags liboqs -mod=vendor ./orderer/common/cluster -run 'TestPQClusterAuthentication|TestCompareCertPublicKeys'
```

For the Go Gateway sample:

```sh
cd ../fabric-samples/asset-transfer-basic/application-gateway-go
go test -tags liboqs ./...
go build -tags liboqs -o /tmp/asset-transfer-falcon .
```

The sample automatically selects `hash.NONE` when its enrollment certificate
contains a Falcon key. Its local library replacement must point at this modified
library. Before sharing, publish the library and pin the same revision in Fabric
and the sample, then refresh Fabric's vendor directory. Follow the
[publishing checklist](pq_contributing.md) for the repository order.

## Docker builds

Peer, orderer, and tools Dockerfiles install the pinned native dependency when
`GO_TAGS` includes `liboqs`. The static library requires no `liboqs.so` in the
runtime image. These image builds need network access and CMake in their builder
stage; the Dockerfiles install CMake automatically.

```sh
make docker-pq
```

This builds the peer, orderer, and tools images, including a Falcon-enabled
`cryptogen`. The `Verify PQ Build` workflow runs these builds on a fresh checkout.

Other native build environments must supply a liboqs library built for the
same architecture as the Go binary. Cross-compilation requires a matching C
compiler and native library; setting `GOARCH` alone is insufficient.
