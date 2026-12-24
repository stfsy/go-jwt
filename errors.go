package gojwt

import (
	"context"
	"errors"
)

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
	// ErrClaimsRejected indicates a configured ClaimsChecker rejected the token.
	ErrClaimsRejected = errors.New("claims check rejected token")
)

// ErrorType classifies JWT authentication failures for HTTP error formatting and troubleshooting logs.
type ErrorType string

const (
	// ErrorTypeMissingToken indicates no bearer token was supplied.
	ErrorTypeMissingToken ErrorType = "missing_token"
	// ErrorTypeTokenTooLarge indicates the raw JWT exceeded MaxTokenBytes.
	ErrorTypeTokenTooLarge ErrorType = "token_too_large"
	// ErrorTypeInvalidHeader indicates a malformed Authorization or JOSE header.
	ErrorTypeInvalidHeader ErrorType = "invalid_header"
	// ErrorTypeInvalidAlgorithm indicates an unsupported, disallowed, or key-mismatched algorithm.
	ErrorTypeInvalidAlgorithm ErrorType = "invalid_algorithm"
	// ErrorTypeUnknownKey indicates the signing key ID could not be resolved.
	ErrorTypeUnknownKey ErrorType = "unknown_key"
	// ErrorTypeInvalidSignature indicates signature verification failed.
	ErrorTypeInvalidSignature ErrorType = "invalid_signature"
	// ErrorTypeTokenExpired indicates the token has expired.
	ErrorTypeTokenExpired ErrorType = "token_expired"
	// ErrorTypeTokenNotYetValid indicates the token is not yet valid (nbf).
	ErrorTypeTokenNotYetValid ErrorType = "token_not_yet_valid"
	// ErrorTypeInvalidIssuedAt indicates the token iat claim is invalid or in the future.
	ErrorTypeInvalidIssuedAt ErrorType = "invalid_issued_at"
	// ErrorTypeInvalidIssuer indicates the token issuer does not match configuration.
	ErrorTypeInvalidIssuer ErrorType = "invalid_issuer"
	// ErrorTypeInvalidAudience indicates the token audience does not match configuration.
	ErrorTypeInvalidAudience ErrorType = "invalid_audience"
	// ErrorTypeMissingClaim indicates a required claim is missing or invalid.
	ErrorTypeMissingClaim ErrorType = "missing_claim"
	// ErrorTypeInvalidCustomClaim indicates a custom claim key or value is invalid.
	ErrorTypeInvalidCustomClaim ErrorType = "invalid_custom_claim"
	// ErrorTypeClaimsRejected indicates a ClaimsChecker callback rejected the token.
	ErrorTypeClaimsRejected ErrorType = "claims_rejected"
	// ErrorTypeInternal indicates a context cancellation, uninitialized dependency, or unexpected error.
	ErrorTypeInternal ErrorType = "internal"
)

// ClassifyError maps a validation error to a stable ErrorType for logging and HTTP error formatting.
func ClassifyError(err error) ErrorType {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrMissingToken):
		return ErrorTypeMissingToken
	case errors.Is(err, ErrTokenTooLarge):
		return ErrorTypeTokenTooLarge
	case errors.Is(err, ErrInvalidHeader):
		return ErrorTypeInvalidHeader
	case errors.Is(err, ErrInvalidAlgorithm):
		return ErrorTypeInvalidAlgorithm
	case errors.Is(err, ErrUnknownKey):
		return ErrorTypeUnknownKey
	case errors.Is(err, ErrInvalidSignature):
		return ErrorTypeInvalidSignature
	case errors.Is(err, ErrTokenExpired):
		return ErrorTypeTokenExpired
	case errors.Is(err, ErrTokenNotYetValid):
		return ErrorTypeTokenNotYetValid
	case errors.Is(err, ErrInvalidIssuedAt):
		return ErrorTypeInvalidIssuedAt
	case errors.Is(err, ErrInvalidIssuer):
		return ErrorTypeInvalidIssuer
	case errors.Is(err, ErrInvalidAudience):
		return ErrorTypeInvalidAudience
	case errors.Is(err, ErrMissingClaim):
		return ErrorTypeMissingClaim
	case errors.Is(err, ErrInvalidCustomClaim):
		return ErrorTypeInvalidCustomClaim
	case errors.Is(err, ErrClaimsRejected):
		return ErrorTypeClaimsRejected
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return ErrorTypeInternal
	default:
		return ErrorTypeInternal
	}
}
