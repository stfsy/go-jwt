# Copilot Coding Agent Instructions — go-jwt

Scope and intent
- Single Go package `gojwt` (`github.com/stfsy/go-jwt`) for issuing and validating asymmetric JWTs, loading public/private RFC 7517 JWKS keys, and enforcing bearer authentication in HTTP middleware. Keep edits minimal, preserve security checks, and run tests.

Key files
- `doc.go` — package overview and usage summary
- `errors.go` — sentinel validation and key errors
- `claims.go` — `Claims`, `ValidateClaims`, custom claim accessors (`Get`, `GetString`, `GetStringSlice`), context helpers (`WithClaims`, `ClaimsFromContext`)
- `keys.go` — `KeyProvider`, `StaticKeyProvider`, key ID and asymmetric public key strength validation, JSON duplicate-key & nesting-depth checks
- `jwks_public.go` — `FileKeyProvider`, `NewFileKeyProvider`, `NewJWKSKeyProviderFromBytes`
- `jwks_private.go` — `LoadSignerFromJWKSFile`, `LoadSignerFromJWKSBytes`
- `validator.go` — `Validator`, `ValidatorConfig`, `ExtractBearerToken`, `ValidateRequest`, `ValidateToken`, `WithZeroLeeway`
- `issuer.go` — `Issuer`, `IssuerConfig`, `IssuerFileConfig`, `IssueRequest`, `Issue`
- `middleware.go` — `Middleware`, `MiddlewareConfig`, `ServeHTTP`, `Wrap`
- `test.sh` (vet + tests), `fuzz.sh`, `lint.sh`

Architecture and security invariants
- Asymmetric signing algorithms only: `RS256`, `ES256`, `ES384`, `ES512`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. Symmetric (`HS*`) and `"none"` are always rejected.
- Strict JOSE header allowlist (`alg`, `typ`, `kid`); `typ` defaults to `"at+jwt"` (configurable via `HeaderType`).
- Canonical `base64.RawURLEncoding.Strict()` decoding and duplicate JSON key rejection (12-level nesting depth cap) on JWT and JWKS payloads.
- Minimum/maximum key strength enforced on both issuance and verification: RSA 2048–8192 bits (positive odd N, odd E in `[65537, MaxRSAExponent]`), ECDSA P-256/P-384/P-521, Ed25519.
- All timestamps (`iat`, `nbf`, `exp`) are strictly integer Unix seconds normalized to UTC, with `nbf < exp` and `iat < exp`.
- Error messages must never leak raw JWTs or private key material.
- Private JWKS buffers are zeroized on a best-effort basis with `clear(...)` after parsing.

Developer workflows
- Build: `go build ./...`
- Tests: run `./test.sh` (includes `go vet`; CI adds `-race`).
- Fuzz: `./fuzz.sh` (per-target with `-fuzztime`); Lint: `./lint.sh` (dockerized golangci-lint).
- Go toolchain: see `go.mod` (`go 1.27.0`).

Commit style
- Conventional Commits, e.g., `feat(validator): add custom ClaimsChecker`, `fix(jwks): reject duplicate JSON keys`.
