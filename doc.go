// Package gojwt provides asymmetric JWT issuance, strict validation, RFC 7517 JWKS
// key loading, and HTTP bearer authentication middleware.
//
// # Token Profile
//
// By default, tokens follow RFC 9068 ("typ": "at+jwt", configurable via HeaderType)
// and enforce standard RFC 7519 claims (iss, aud, sub, iat, nbf, exp, jti) alongside
// optional custom claims in Claims.Custom. Callers can require specific custom claim keys
// via ValidatorConfig.RequiredClaims and enforce application-specific rules or live
// revocation via ValidatorConfig.ClaimsChecker.
//
// # Cryptographic Guarantees
//
// Only asymmetric signing algorithms are supported: EdDSA (Ed25519), ES256 (P-256),
// ES384 (P-384), ES512 (P-521), RS256 (RSA 2048–8192 bits with odd exponent in
// [65537, MaxRSAExponent]), and post-quantum ML-DSA-44 / ML-DSA-65 / ML-DSA-87
// (NIST FIPS 204 / RFC 9964 via Go's standard library crypto/mldsa). Symmetric algorithms
// (HS*), "none", non-canonical base64url segments, duplicate JSON keys, and unexpected JOSE
// headers (outside alg, typ, kid) are always rejected. All timestamps are strictly validated
// as integer Unix seconds and normalized to UTC. Error messages never leak raw JWTs or
// private key material.
//
// # Typical Usage
//
// On the issuing side, construct an Issuer from a crypto.Signer or a single-key private
// JWKS file (NewIssuer / NewIssuerFromJWKSFile) and call Issue.
//
// On the verifying side, construct a KeyProvider (NewFileKeyProvider,
// NewJWKSKeyProviderFromBytes, or NewStaticKeyProvider), pass it to NewValidator, and
// either call ValidateToken / ValidateRequest directly or attach Middleware via Wrap
// (net/http) or ServeHTTP(w, r, next).
package gojwt
