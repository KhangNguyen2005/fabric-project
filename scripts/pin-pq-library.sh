#!/usr/bin/env bash
# Copyright University of Utah. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -lt 1 || $1 != *@* ]]; then
    echo "Usage: $0 LIBRARY_MODULE@REVISION [CONSUMER_DIRECTORY ...]" >&2
    exit 2
fi
reference=$1
shift
library_module=${reference%@*}
canonical_module=github.com/hyperledger/fabric-lib-go
if [[ $# -eq 0 ]]; then
    set -- "$PWD"
fi
for consumer in "$@"; do
    if [[ ! -f "$consumer/go.mod" ]]; then
        echo "No go.mod in $consumer" >&2
        exit 2
    fi
done

# Resolve remotely available code outside the local workspace before editing consumers.
export GOWORK=off
unset GOFLAGS
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
resolved_version=$(
    cd "$scratch"
    go list -m -f '{{.Version}}' "$reference"
)
library_dir=$(
    cd "$scratch"
    go mod download "$library_module@$resolved_version"
    go list -m -f '{{.Dir}}' "$library_module@$resolved_version"
)
if [[ ! -f "$library_dir/bccsp/pq/falcon_liboqs.go" ]]; then
    echo "The published revision does not contain the Falcon adapter; consumers were not changed." >&2
    exit 1
fi

for consumer in "$@"; do
    (
        cd "$consumer"
        if [[ $library_module == "$canonical_module" ]]; then
            go mod edit "-dropreplace=$canonical_module"
            go mod edit "-require=$canonical_module@$resolved_version"
        else
            go mod edit "-replace=$canonical_module=$library_module@$resolved_version"
        fi
        go mod tidy
        # Refresh existing vendor trees; applications without one stay in module mode.
        if [[ -d vendor ]]; then
            go mod vendor
        fi
    )
done
printf 'Pinned %s@%s. Review module/vendor changes and run the PQ tests before committing.\n' "$library_module" "$resolved_version"
