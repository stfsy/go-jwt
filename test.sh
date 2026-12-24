#!/bin/bash

set -euo pipefail

go vet ./...

# if GITHUB_ACTIONS is set then we are running in CI
if [[ "${GITHUB_ACTIONS:-}" != "" ]]; then
    go test -cover -race -timeout 30s ./...
else
    go test -cover -timeout 30s ./...
fi
