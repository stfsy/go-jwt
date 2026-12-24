# Security Audit Findings — `github.com/stfsy/go-jwt`

**Audit Date:** 2026-12-24  
**Scope:** All Go source files, tests, and `go.mod`/`go.sum` in `github.com/stfsy/go-jwt`.  
**Reviewer:** Go Security Architect (`golang-security-architect`)

---

## Summary

| Severity | Count | Open | Fixed | Accepted / Deferred |
| :--- | :---: | :---: | :---: | :---: |
| **Critical** | 0 | 0 | 0 | 0 |
| **High** | 2 | 0 | 2 | 0 |
| **Medium** | 2 | 0 | 2 | 0 |
| **Low** | 4 | 0 | 4 | 0 |
| **Info** | 2 | 0 | 2 | 0 |
| **Total** | **10** | **0** | **10** | **0** |

### Findings Index

| ID | Severity | Title | Status |
| :--- | :--- | :--- | :--- |
| `SEC-01` | **High** | Missing Duplicate JSON Key Rejection & Non-Canonical Base64url / CRLF Smuggling in JWT Validation | `Fixed` |
| `SEC-02` | **High** | Unbounded RSA Public Key Modulus Size & Missing Exponent Upper Bound / Sign Checks | `Fixed` |
| `SEC-03` | **Medium** | RFC 7517 `key_ops`, `oth`, and `k` Parameters Ignored During JWK Parsing | `Fixed` |
| `SEC-04` | **Medium** | Embedded Control Characters Permitted in `kid` and Validated String Claims | `Fixed` |
| `SEC-05` | **Low** | Nil-Receiver and Nil-Dependency Panic Surfaces | `Fixed` |
| `SEC-06` | **Low** | Unbounded RSA Private CRT Parameter Sizes & Missing Ed25519 Error-Path Zeroization | `Fixed` |
| `SEC-07` | **Low** | No Explicit Nesting Depth Limit in `rejectDuplicateJSONKeys` | `Fixed` |
| `SEC-08` | **Low** | Zero Clock-Skew Leeway Cannot Be Configured & `iat >= exp` Is Accepted | `Fixed` |
| `SEC-09` | **Info** | Go `encoding/json` String Immutability Limits Zeroization & Unix FIFO Blocking on `os.Open` | `Fixed` |
| `SEC-10` | **Info** | Unknown JOSE Header Parameters Permitted & Unchecked Emitted Token Size | `Fixed` |

---

## Detailed Findings

### `SEC-01` — Missing Duplicate JSON Key Rejection & Non-Canonical Base64url / CRLF Smuggling in JWT Validation
- **Status:** `Fixed`
- **Severity:** High
- **CWE:** CWE-436 (Interpretation Conflict) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Affected Files:**
  - `validator.go` (`ValidateToken`)
  - `keys.go` (`rejectDuplicateJSONKeys`)
- **Description & Risk:**
  1. `rejectDuplicateJSONKeys` is called for JWKS parsing but never on the decoded JWT JOSE header or payload. `golang-jwt/jwt/v5` uses `encoding/json.Unmarshal` (last-key-wins), creating parser-differential risks in polyglot architectures where an upstream gateway/WAF uses first-key-wins JSON parsing (e.g., duplicate `sub`, `typ`, or `kid`).
  2. `golang-jwt/jwt/v5` uses non-strict `base64.RawURLEncoding.DecodeString`, which silently strips `\r`/`\n` and ignores non-zero trailing bits in the final base64url character. Distinct raw token strings (e.g., `\r`/`\n` injected into the signature segment or mutated trailing bits on Ed25519/ES256 signatures) still pass `ValidateToken`, bypassing raw-token replay caches, revocation lists, or rate limiters.
- **Remediation:**
  Split `rawToken` into 3 segments before `jwt.ParseWithClaims`, reject control characters, decode all 3 segments using `base64.RawURLEncoding.Strict().DecodeString`, and run `rejectDuplicateJSONKeys` on both decoded header and payload JSON.

---

### `SEC-02` — Unbounded RSA Public Key Modulus Size & Missing Exponent Upper Bound / Sign Checks
- **Status:** `Fixed`
- **Severity:** High
- **CWE:** CWE-400 (Uncontrolled Resource Consumption) / CWE-681 (Incorrect Conversion between Numeric Types)
- **Affected Files:**
  - `keys.go` (`ValidatePublicKey`)
  - `jwks_public.go` (`parseRSAPublicJWK`)
- **Description & Risk:**
  - While private RSA keys are capped at 8192 bits and `e <= math.MaxInt32`, `ValidatePublicKey` and `parseRSAPublicJWK` enforce no upper bound on `N.BitLen()`, no `math.MaxInt32` cap on `E`, and no sign/oddness checks on `N`.
  - A malicious or compromised public JWKS (within 1 MiB) can specify a multi-megabit RSA modulus causing severe CPU/memory DoS during verification, or an exponent > `math.MaxInt32` that truncates on 32-bit targets or fails at verification time.
- **Remediation:**
  Define a shared `MaxRSAKeyBits = 8192` and `MaxRSAExponent = math.MaxInt32`. Enforce `N.Sign() > 0`, `N.Bit(0) == 1`, `MinRSAKeyBits <= N.BitLen() <= MaxRSAKeyBits`, and `65537 <= E <= MaxRSAExponent` (odd) in `ValidatePublicKey`, and enforce `eBig.Int64() <= math.MaxInt32` in `parseRSAPublicJWK`.

---

### `SEC-03` — RFC 7517 `key_ops`, `oth`, and `k` Parameters Ignored During JWK Parsing
- **Status:** `Fixed`
- **Severity:** Medium
- **CWE:** CWE-321 / CWE-327 (Improper Cryptographic Key Usage Enforcement)
- **Affected Files:**
  - `jwks_public.go` (`jwkEntry`, `parseJWKPublicKey`)
  - `jwks_private.go` (`LoadSignerFromJWKSBytes`)
- **Description & Risk:**
  - `jwkEntry` validates `use` but ignores RFC 7517 §4.3 `key_ops`, RFC 7518 §6.3.2.7 `oth` (multi-prime RSA private factors), and `k` (symmetric key material).
  - Keys marked `"key_ops": ["encrypt"]` (without `"use": "enc"`) are silently accepted for signing/verification, violating key-separation invariants. Public JWKs containing `"oth"` or `"k"` bypass the private-parameter check.
- **Remediation:**
  Add `KeyOps`, `Oth`, and `K` to `jwkEntry`. Reject non-empty `Oth` or `K` in both loaders. Enforce `key_ops` when present: public verification keys must allow `"verify"` (and no encryption/wrapping/derivation/signing ops); private signing keys must allow `"sign"` (and no encryption/wrapping/derivation ops).

---

### `SEC-04` — Embedded Control Characters Permitted in `kid` and Validated String Claims
- **Status:** `Fixed`
- **Severity:** Medium
- **CWE:** CWE-117 (Improper Output Neutralization for Logs) / CWE-93 (CRLF Injection)
- **Affected Files:**
  - `keys.go` (`ValidateKeyID`)
  - `claims.go` (`requireTrimmedNonEmpty`)
- **Description & Risk:**
  - `ValidateKeyID` and `requireTrimmedNonEmpty` only reject leading/trailing whitespace, allowing embedded `\u0000`, `\r`, `\n`, or ANSI escape sequences in `kid`, `iss`, `aud`, `sub`, `jti`, and custom claims.
  - Downstream `KeyProvider` lookups and audit logs recording these fields may suffer log forging, header injection, or NUL-byte truncation.
- **Remediation:**
  Reject control characters (`containsControlChar`) in both `ValidateKeyID` and `requireTrimmedNonEmpty`.

---

### `SEC-05` — Nil-Receiver and Nil-Dependency Panic Surfaces
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-476 (NULL Pointer Dereference)
- **Affected Files:**
  - `validator.go` (`ValidateToken`, `ValidateRequest`, `ValidateAuthorizationHeader`)
  - `issuer.go` (`Issue`)
  - `middleware.go` (`ServeHTTP`, `Wrap`)
  - `keys.go` (`ValidatePublicKey`, `signingMethodForPublicKey`)
- **Description & Risk:**
  Nil or zero-value receivers on `Validator`, `Issuer`, and `Middleware`, nil `w`/`next` in `Middleware.ServeHTTP`, or a custom `elliptic.Curve` returning nil `Params()` can trigger panics instead of failing closed with explicit errors.
- **Remediation:**
  Add defensive nil checks across `Validator`, `Issuer`, `Middleware`, and `keys.go` curve error formatting.

---

### `SEC-06` — Unbounded RSA Private CRT Parameter Sizes & Missing Ed25519 Error-Path Zeroization
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-400 (Uncontrolled Resource Consumption) / CWE-226 (Sensitive Information in Resource Not Removed Before Reuse)
- **Affected Files:**
  - `jwks_private.go` (`parseEd25519PrivateJWK`, `parseRSAPrivateJWK`)
- **Description & Risk:**
  - `parseRSAPrivateJWK` caps `n.BitLen()` at `MaxRSAPrivateKeyBits` (8192), but does not cap `d`, `p`, `q`, `dp`, `dq`, or `qi` before `priv.Validate()`.
  - `parseEd25519PrivateJWK` does not `clear(priv)` on error paths after `ed25519.NewKeyFromSeed(dBytes)`.
- **Remediation:**
  Cap `d, p, q, dp, dq, qi` bit lengths to `<= MaxRSAKeyBits` immediately after decoding, and call `clear(priv)` on error returns in `parseEd25519PrivateJWK`.

---

### `SEC-07` — No Explicit Nesting Depth Limit in `rejectDuplicateJSONKeys`
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-674 (Uncontrolled Recursion)
- **Affected Files:**
  - `keys.go` (`rejectDuplicateJSONKeys`, `checkJSONValueDuplicateKeys`)
- **Description & Risk:**
  `checkJSONValueDuplicateKeys` recurses without an explicit depth bound, relying on Go's `encoding/json` default `10000` limit.
- **Remediation:**
  Enforce an explicit `maxJSONNestingDepth = 12` cap inside `checkJSONValueDuplicateKeys`.

---

### `SEC-08` — Zero Clock-Skew Leeway Cannot Be Configured & `iat >= exp` Is Accepted
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-613 (Insufficient Session Expiration)
- **Affected Files:**
  - `validator.go` (`NewValidator`)
  - `claims.go` (`ValidateClaims`)
- **Description & Risk:**
  - `ValidatorConfig.Leeway == 0` always defaults to `DefaultLeeway` (30s), preventing callers from configuring strict 0s leeway.
  - `ValidateClaims` checks `nbf < exp` but does not check `iat < exp`.
- **Remediation:**
  Add `WithZeroLeeway()` so strict 0s leeway is explicitly configurable, and enforce `c.IssuedAt.Before(c.ExpiresAt)` in `ValidateClaims`.

---

### `SEC-09` — Go `encoding/json` String Immutability Limits Zeroization & Unix FIFO Blocking on `os.Open`
- **Status:** `Fixed`
- **Severity:** Info
- **CWE:** CWE-226 / CWE-367
- **Affected Files:**
  - `jwks_private.go`
  - `jwks_public.go`
  - `README.md`
- **Description & Risk:**
  `json.Unmarshal` into `string` struct fields allocates immutable heap strings that cannot be zeroized; `os.Open` on an operator-configured path would block on a Unix FIFO before `f.Stat()`.
- **Remediation:**
  Document best-effort buffer zeroization and trusted-path assumptions clearly in `README.md` and godoc comments.

---

### `SEC-10` — Unknown JOSE Header Parameters Permitted & Unchecked Emitted Token Size
- **Status:** `Fixed`
- **Severity:** Info
- **CWE:** Defense in Depth
- **Affected Files:**
  - `validator.go` (`resolveAndVerifyHeader`)
  - `issuer.go` (`issue`)
- **Description & Risk:**
  - `resolveAndVerifyHeader` uses a denylist (`crit`, `jku`, `jwk`, `x5u`, `x5c`) instead of an allowlist (`alg`, `typ`, `kid`), allowing unexpected header extensions (`b64`, `cty`, `zip`, `x5t`, etc.).
  - `Issuer.issue` does not verify `len(signed) <= MaxTokenBytes`, so an issuer could emit a token that `Validator` rejects.
- **Remediation:**
  Enforce a strict JOSE header allowlist (`alg`, `typ`, `kid`) in `resolveAndVerifyHeader`, and check `len(signed) <= MaxTokenBytes` in `Issuer.issue`.
