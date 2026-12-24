#!/bin/bash

set -euo pipefail

# Run fuzz tests for bearer token extraction
go test -fuzz=FuzzExtractBearerToken -fuzztime=60s

# Run fuzz tests for JWT validation
go test -fuzz=FuzzValidateToken -fuzztime=60s

# Run fuzz tests for public JWKS parsing
go test -fuzz=FuzzNewJWKSKeyProviderFromBytes -fuzztime=60s

# Run fuzz tests for private JWKS parsing
go test -fuzz=FuzzLoadSignerFromJWKSBytes -fuzztime=60s

# Run with race detector for shorter time
go test -fuzz=FuzzExtractBearerToken -race -fuzztime=15s
go test -fuzz=FuzzValidateToken -race -fuzztime=15s
go test -fuzz=FuzzNewJWKSKeyProviderFromBytes -race -fuzztime=15s
go test -fuzz=FuzzLoadSignerFromJWKSBytes -race -fuzztime=15s
