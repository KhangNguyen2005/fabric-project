# Publishing the PQ changes

The changes span three repositories: `fabric-lib-go`, Fabric, and the Go
Gateway sample in `fabric-samples`. Publish them in that order. This checklist
does not push, commit, or change any remote automatically.

## 1. Publish the library first

In `fabric-lib-go`, run `make build-pq test-pq`, review the diff, then commit and
push the library changes to your fork. Include the adapter, tests, Makefile,
native installer, documentation, and Falcon CI job. Do not commit `build/` or
the generated native installation.

Use the full published commit hash for the next step. A branch name can move;
a commit identifies the code that was actually tested.

## 2. Pin the published library in Fabric

The current `replace ... => ../fabric-lib-go` supports local development. It
must be replaced with a published dependency before the change is independently
reproducible in module mode. Merely deleting it would select the older upstream
release, which does not contain this PQ implementation.

From Fabric, set `LIBRARY_COMMIT` to the commit pushed in step 1:

```sh
LIBRARY_COMMIT=YOUR_PUBLISHED_FULL_COMMIT_HASH
scripts/pin-pq-library.sh "github.com/siddkapo/fabric-lib-go@$LIBRARY_COMMIT" \
    . ../fabric-samples/asset-transfer-basic/application-gateway-go
make native-pq test-pq
```

Omit the sample directory if it is not checked out. The helper first downloads
the published revision and checks that it contains the Falcon adapter. It then
pins both consumers to the resolved version, runs `go mod tidy`, and refreshes
existing vendor directories. An unpublished or pre-Falcon revision is rejected
before editing either consumer. No commit or push is performed by the helper.

This keeps existing import paths while pinning your fork to an immutable Go
pseudo-version. It is appropriate for sharing your fork. For a contribution
to Hyperledger itself, land the library change there first, then remove the
replacement and require the official version that contains it:

```sh
scripts/pin-pq-library.sh \
    github.com/hyperledger/fabric-lib-go@OFFICIAL_VERSION_CONTAINING_PQ \
    . ../fabric-samples/asset-transfer-basic/application-gateway-go
```

Do not run the latter commands with an older official version. After either
dependency update, run the affected tests from `falcon_signatures.md`, review
`go.mod`, `go.sum`, and the entire vendor diff, and commit them together with
the Fabric changes. The vendored adapter must match the published library.

## 3. Update the Go Gateway sample

In `fabric-samples/asset-transfer-basic/application-gateway-go`, apply the same
published library replacement (or official requirement) as Fabric and run
`go mod tidy` (already done if passed to the helper above).
Configure `CGO_ENABLED=1` and `PKG_CONFIG_PATH` for the native
installation, then run:

```sh
go test -tags liboqs ./...
go build -tags liboqs -o /tmp/asset-transfer-pq .
```

Commit the application, its PQ tests and documentation, and its module files.
Review unrelated sample changes separately; avoid adding generated identities,
private keys, old binary/configuration directories, or build outputs.

## Native dependency and verification

Commit `scripts/build-liboqs.sh` in both Fabric and the library. The identical
helpers pin the release and SHA-256 checksum; fresh clones download the native
source during setup. No machine-specific installation path is committed.
Docker builds use the same helper. Each contributor builds liboqs for their
own architecture rather than committing `liboqs.a`.

Fabric's `Verify PQ Build` workflow builds and tests the vendored code on a fresh
checkout, then builds and smoke-tests the peer, orderer, and tools images.
Run `make docker-pq` locally to build the same images. The existing dependency
checks still require the published pin; vendored-build success alone does not
make a sibling-directory replacement suitable for publishing.

Report native tests, Docker image tests, and live-network tests separately in
the PR; a successful native build does not validate the latter two. Falcon
support uses experimental OQS encodings, not finalized FN-DSA conformance.
