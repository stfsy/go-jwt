# go-jwt

An opinionated, security-hardened Go library for issuing and validating asymmetric JWTs, loading public and private RFC 7517 JWKS keys, and enforcing bearer authentication in HTTP services.

## Features

- **Asymmetric signing & verification only**: `EdDSA` (Ed25519), `ES256` (P-256), `ES384` (P-384), `ES512` (P-521), and `RS256` (RSA 2048–8192 bits). Symmetric (`HS*`) algorithms and `none` are always rejected.
- **Standard RFC 7519 & RFC 9068 claims with flexible custom claims**:
  - Defaults to JOSE `"typ": "at+jwt"` (configurable via `HeaderType`).
  - Enforces required registered claims (`iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`) and supports arbitrary custom claims in `Claims.Custom` with typed helpers (`Get`, `GetString`, `GetStringSlice`).
  - Supports declarative `RequiredClaims` and a `ClaimsChecker` callback for application-specific authorization or live revocation checks.
- **RFC 7517 JWKS loaders**:
  - Public JWKS loading from file (`NewFileKeyProvider`) or memory (`NewJWKSKeyProviderFromBytes`) for verification and key rotation, enforcing `use: "sig"` and `key_ops` (`"verify"`).
  - Single-key private JWKS loading from file (`LoadSignerFromJWKSFile` / `NewIssuerFromJWKSFile`) or memory (`LoadSignerFromJWKSBytes`) with automatic algorithm derivation, `key_ops` (`"sign"`) enforcement, and best-effort buffer zeroization.
- **Strict validation & defense in depth**:
  - Enforces a strict JOSE header allowlist (`alg`, `typ`, `kid`), canonical base64url decoding, duplicate JSON key rejection (with a 12-level nesting depth cap) on both JWT and JWKS payloads, control-character rejection, duplicate `Authorization` header rejection, and key strength checks.
  - Enforces exact `iss`, `aud`, integer Unix timestamps normalized to UTC, and configurable clock-skew leeway (capped at 2 minutes, or strict 0s via `WithZeroLeeway()`).
  - Never leaks raw JWTs or private key material in error messages.
- **Framework-agnostic HTTP middleware**:
  - Standard `net/http` integration via `Middleware.Wrap` and chained middleware via `Middleware.ServeHTTP(w, r, next)`.
  - Pluggable `ErrorHandler` for custom 401 responses and immutable context helpers (`WithClaims`, `ClaimsFromContext`).

## Installation

```bash
go get github.com/stfsy/go-jwt
```

Requires Go 1.25 or later.

## Token Profile

### JOSE Header

| Parameter | Value | Notes |
| :--- | :--- | :--- |
| `alg` | `EdDSA`, `ES256`, `ES384`, `ES512`, `RS256` | Asymmetric signing only; algorithm must match the resolved key type and curve. |
| `kid` | `<key_id>` | Required non-empty key identifier (max 256 bytes, no leading/trailing whitespace or control characters). |
| `typ` | `"at+jwt"` (default) | Configurable via `HeaderType`. Only `alg`, `typ`, and `kid` headers are accepted. |

### Claims Schema

| Claim | Type | Description |
| :--- | :--- | :--- |
| `iss` | `string` | Exact token issuer. |
| `aud` | `string` | Exact single-string audience (array audiences are rejected). |
| `sub` | `string` | Subject identifier. |
| `iat` | `number` | Issued-at integer Unix timestamp (UTC); must be strictly before `exp`. |
| `nbf` | `number` | Not-before integer Unix timestamp (UTC); must be strictly before `exp`. |
| `exp` | `number` | Expiration integer Unix timestamp (UTC). |
| `jti` | `string` | Unique token ID (defaults to `<prefix>_<32 hex chars>`, customizable via `WithIDGenerator`). |
| *(custom)* | `any` | Optional non-registered claims stored in `Claims.Custom`. |

## Quick Usage

### Issuing and Validating Tokens

```go
package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"

	gojwt "github.com/stfsy/go-jwt"
)

func main() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Create an Issuer (signing algorithm is derived automatically from Signer).
	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:   "https://auth.example.com",
		Audience: "example-api",
		KeyID:    "key-2026-01",
		Signer:   priv,
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Issue a signed JWT with optional custom claims.
	issued, err := issuer.Issue(gojwt.IssueRequest{
		Subject: "user-123",
		Custom: map[string]any{
			"scope": []string{"read", "write"},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	// 3. Create a Validator backed by a KeyProvider.
	keyProvider, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{
		"key-2026-01": pub,
	})
	if err != nil {
		log.Fatal(err)
	}

	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:         "https://auth.example.com",
		Audience:       "example-api",
		KeyProvider:    keyProvider,
		RequiredClaims: []string{"scope"},
	})
	if err != nil {
		log.Fatal(err)
	}

	// 4. Validate the token and inspect UTC-normalized claims.
	claims, err := validator.ValidateToken(context.Background(), issued.Token)
	if err != nil {
		log.Fatal(err)
	}

	scopes, _ := claims.GetStringSlice("scope")
	fmt.Printf("sub=%s jti=%s scopes=%v\n", claims.Subject, claims.ID, scopes)
}
```

### Loading Keys from JWKS Files

For production deployments, load the active private signing key from a single-key RFC 7517 private JWKS file and verify tokens against a public JWKS file (which may contain multiple keys for seamless rotation):

```go
// Issuer side: reads a single-key private JWKS file once at startup.
issuer, err := gojwt.NewIssuerFromJWKSFile(gojwt.IssuerFileConfig{
	PrivateJWKSFile: "/etc/secrets/private-jwks.json",
	Issuer:          "https://auth.example.com",
	Audience:        "example-api",
})

// Verifier side: reads a multi-key public JWKS file once at startup.
keyProvider, err := gojwt.NewFileKeyProvider("/etc/config/public-jwks.json")
validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
	Issuer:      "https://auth.example.com",
	Audience:    "example-api",
	KeyProvider: keyProvider,
})
```

If your keys are already in memory (for example, fetched from a secret manager), use `LoadSignerFromJWKSBytes` and `NewJWKSKeyProviderFromBytes`.

### HTTP Middleware

```go
mw, err := gojwt.NewMiddleware(gojwt.MiddlewareConfig{
	Validator: validator,
	// Optional: customize 401 Unauthorized responses.
	// When omitted, Middleware writes a generic JSON 401 response.
	ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	},
})
if err != nil {
	log.Fatal(err)
}

protected := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	claims, ok := gojwt.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fmt.Fprintf(w, "hello %s", claims.Subject)
}))

mux := http.NewServeMux()
mux.Handle("/v1/resources", protected)
```

### Domain Validation and Live Revocation

Use `RequiredClaims` and `ClaimsChecker` to enforce application-specific claims or live revocation:

```go
validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
	Issuer:         "https://auth.example.com",
	Audience:       "example-api",
	KeyProvider:    keyProvider,
	RequiredClaims: []string{"sid"},
	ClaimsChecker: func(ctx context.Context, claims *gojwt.Claims) error {
		sid, _ := claims.GetString("sid")
		if isRevoked(ctx, sid, claims.ID) {
			return errors.New("token revoked")
		}
		return nil
	},
})
```

### Custom `jti` Generator

By default, `Issuer` generates `jti` values using `crypto/rand` as `<prefix>_<32 lowercase hex chars>`. To plug in a custom ID format (such as UUIDv7 or a prefixed ID), pass `WithIDGenerator`:

```go
issuer, err := gojwt.NewIssuer(
	gojwt.IssuerConfig{
		Issuer:   "https://auth.example.com",
		Audience: "example-api",
		KeyID:    "key-2026-01",
		Signer:   priv,
	},
	gojwt.WithIDGenerator(func() (string, error) {
		return myIDGenerator.New("jwt")
	}),
)
```

## Sentinel Errors

Validation failures wrap exported sentinel errors so callers can inspect failures with `errors.Is`:

- `ErrMissingToken` — missing or empty bearer token
- `ErrTokenTooLarge` — raw JWT exceeds `MaxTokenBytes` (16 KiB)
- `ErrInvalidHeader` — malformed `Authorization` header, duplicate `Authorization` headers, wrong `typ`, missing/invalid `kid`, non-canonical base64url header/payload, duplicate JSON keys in header, or unsupported JOSE header (only `alg`, `typ`, `kid` are permitted)
- `ErrInvalidAlgorithm` — unsupported, disallowed, symmetric, `none`, or key-mismatched `alg`
- `ErrUnknownKey` — `KeyProvider` could not resolve `kid`
- `ErrInvalidSignature` — signature verification failed
- `ErrTokenExpired` — `exp` is in the past beyond leeway
- `ErrTokenNotYetValid` — `nbf` is in the future beyond leeway
- `ErrInvalidIssuedAt` — `iat` is in the future beyond leeway or invalid
- `ErrInvalidIssuer` — `iss` mismatch
- `ErrInvalidAudience` — `aud` mismatch or non-string audience
- `ErrMissingClaim` — missing, empty, whitespace-padded, or mistyped required claim
- `ErrInvalidCustomClaim` — invalid custom claim key/value or collision with a registered claim

## Testing, Fuzzing, and Linting

Run unit tests and `go vet`:

```bash
./test.sh
```

Run fuzz tests:

```bash
./fuzz.sh
```

Run `golangci-lint` via Docker:

```bash
./lint.sh
```

## Security Considerations

- Keep access JWTs short-lived (default 15 minutes, capped at 1 hour by default). Use `WithZeroLeeway()` if strict zero-second clock-skew tolerance is required.
- Do not place mutable PII or secrets inside JWT claims; JWTs are signed, not encrypted.
- Prefer route-level `Middleware.Wrap` over a global `Skip` predicate.
- **JWKS file paths & memory zeroization**: File paths passed to `NewFileKeyProvider` and `LoadSignerFromJWKSFile` are assumed to be trusted operator configuration (not attacker-controlled paths such as Unix FIFOs). Raw private JWKS byte buffers and decoded private key slices are zeroized via `clear(...)` on a best-effort basis; because Go's `encoding/json` allocates immutable `string` fields during unmarshaling, intermediate JSON strings remain in heap memory until garbage collected.

## Contributing

1. Fork the repository and create a branch.
2. Run tests and linters locally using `./test.sh` and `./lint.sh`.
3. Make a small, focused change with corresponding tests.
4. Open a PR using Conventional Commits.

## License

MIT
