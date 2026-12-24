package gojwt

import "errors"

var (
	// ErrUnknownKey is returned when a KeyProvider cannot resolve the requested key ID.
	ErrUnknownKey = errors.New("unknown signing key")
	// ErrMissingToken indicates no bearer token was provided.
	ErrMissingToken = errors.New("missing bearer token")
	// ErrTokenTooLarge indicates the raw token exceeded MaxTokenBytes.
	ErrTokenTooLarge = errors.New("bearer token exceeds maximum size")
	// ErrInvalidHeader indicates a malformed Authorization header or JOSE header.
	ErrInvalidHeader = errors.New("invalid header")
	// ErrInvalidAlgorithm indicates an unsupported, disallowed, or key-mismatched signing algorithm.
	ErrInvalidAlgorithm = errors.New("invalid signing algorithm")
	// ErrInvalidSignature indicates the JWT signature or framing could not be verified.
	ErrInvalidSignature = errors.New("invalid token signature")
	// ErrTokenExpired indicates the token exp claim is in the past beyond leeway.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenNotYetValid indicates the token nbf claim is in the future beyond leeway.
	ErrTokenNotYetValid = errors.New("token not yet valid")
	// ErrInvalidIssuedAt indicates the token iat claim is in the future beyond leeway or invalid.
	ErrInvalidIssuedAt = errors.New("invalid issued-at timestamp")
	// ErrInvalidIssuer indicates the token iss claim did not match the configured issuer.
	ErrInvalidIssuer = errors.New("invalid token issuer")
	// ErrInvalidAudience indicates the token aud claim did not match the configured audience.
	ErrInvalidAudience = errors.New("invalid token audience")
	// ErrMissingClaim indicates a required claim was missing or had an invalid value/type.
	ErrMissingClaim = errors.New("missing or invalid claim")
	// ErrInvalidCustomClaim indicates a custom claim key or value is invalid or collides with a registered claim.
	ErrInvalidCustomClaim = errors.New("invalid custom claim")
)
