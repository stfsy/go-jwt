package gojwt

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultHeaderType is the default JOSE header "typ" value per RFC 9068.
	DefaultHeaderType = "at+jwt"
)

var registeredClaimNames = map[string]struct{}{
	"iss": {},
	"aud": {},
	"sub": {},
	"iat": {},
	"nbf": {},
	"exp": {},
	"jti": {},
}

// Claims holds the validated standard claims and any additional custom claims of a JWT.
// All timestamp fields are guaranteed to be in UTC when produced by Validator or Issuer.
type Claims struct {
	Issuer    string         `json:"iss"`
	Audience  string         `json:"aud"`
	Subject   string         `json:"sub"`
	IssuedAt  time.Time      `json:"iat"`
	NotBefore time.Time      `json:"nbf"`
	ExpiresAt time.Time      `json:"exp"`
	ID        string         `json:"jti"`
	Custom    map[string]any `json:"-"`
}

// Clone returns a deep copy of c with an isolated Custom claims map.
// Returns nil when c is nil.
func (c *Claims) Clone() *Claims {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Custom = cloneMap(c.Custom)
	return &cp
}

// Get returns a defensive copy of the custom claim value for key, if present.
func (c *Claims) Get(key string) (any, bool) {
	if c == nil || len(c.Custom) == 0 {
		return nil, false
	}
	val, ok := c.Custom[key]
	if !ok {
		return nil, false
	}
	return cloneValue(val), true
}

// GetString returns the custom claim value for key if it exists and is a string.
func (c *Claims) GetString(key string) (string, bool) {
	if c == nil || len(c.Custom) == 0 {
		return "", false
	}
	val, ok := c.Custom[key]
	if !ok {
		return "", false
	}
	s, ok := val.(string)
	return s, ok
}

// GetStringSlice returns a defensive copy of the custom claim value for key if it exists
// and is a []string or a []any whose elements are all strings.
func (c *Claims) GetStringSlice(key string) ([]string, bool) {
	if c == nil || len(c.Custom) == 0 {
		return nil, false
	}
	val, ok := c.Custom[key]
	if !ok {
		return nil, false
	}
	switch typed := val.(type) {
	case []string:
		return slices.Clone(typed), true
	case []any:
		out := make([]string, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

type claimsContextKey struct{}

// WithClaims returns a child context carrying an isolated copy of claims.
// Passing nil explicitly clears any claims present in an outer context.
func WithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, claims.Clone())
}

// ClaimsFromContext retrieves a defensive copy of the validated JWT claims attached by
// WithClaims or Middleware.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	if ctx == nil {
		return nil, false
	}
	claims, ok := ctx.Value(claimsContextKey{}).(*Claims)
	if !ok || claims == nil {
		return nil, false
	}
	return claims.Clone(), true
}

// ValidateClaims enforces structural invariants shared by both Issuer and Validator.
// It rejects empty, whitespace-padded, or control-character-containing required fields,
// invalid custom claim keys/collisions, non-positive timestamps, and invalid lifetimes
// (nbf >= exp or iat >= exp).
func ValidateClaims(c *Claims) error {
	if c == nil {
		return fmt.Errorf("%w: claims must not be nil", ErrMissingClaim)
	}

	requiredFields := []struct {
		name  string
		value string
	}{
		{"iss", c.Issuer},
		{"aud", c.Audience},
		{"sub", c.Subject},
		{"jti", c.ID},
	}
	for _, f := range requiredFields {
		if err := requireTrimmedNonEmpty(f.name, f.value); err != nil {
			return fmt.Errorf("%w: %w", ErrMissingClaim, err)
		}
	}

	if err := validateCustomClaims(c.Custom); err != nil {
		return err
	}

	if c.IssuedAt.IsZero() || c.IssuedAt.Unix() <= 0 {
		return fmt.Errorf("%w: iat must be a positive timestamp", ErrMissingClaim)
	}
	if c.NotBefore.IsZero() || c.NotBefore.Unix() <= 0 {
		return fmt.Errorf("%w: nbf must be a positive timestamp", ErrMissingClaim)
	}
	if c.ExpiresAt.IsZero() || c.ExpiresAt.Unix() <= 0 {
		return fmt.Errorf("%w: exp must be a positive timestamp", ErrMissingClaim)
	}
	if !c.NotBefore.Before(c.ExpiresAt) {
		return fmt.Errorf("%w: nbf must be strictly before exp", ErrMissingClaim)
	}
	if !c.IssuedAt.Before(c.ExpiresAt) {
		return fmt.Errorf("%w: iat must be strictly before exp", ErrMissingClaim)
	}

	return nil
}

func validateCustomClaims(custom map[string]any) error {
	for k, v := range custom {
		if err := requireTrimmedNonEmpty("custom claim key", k); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCustomClaim, err)
		}
		if _, reserved := registeredClaimNames[k]; reserved {
			return fmt.Errorf("%w: key %q collides with a registered claim", ErrInvalidCustomClaim, k)
		}
		if err := validateCustomValue(k, v, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateCustomValue(key string, val any, depth int) error {
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("%w: claim %q exceeds maximum nesting depth of %d", ErrInvalidCustomClaim, key, maxJSONNestingDepth)
	}
	switch typed := val.(type) {
	case string:
		if containsControlChar(typed) {
			return fmt.Errorf("%w: claim %q must not contain control characters", ErrInvalidCustomClaim, key)
		}
	case []string:
		for _, item := range typed {
			if containsControlChar(item) {
				return fmt.Errorf("%w: claim %q must not contain control characters", ErrInvalidCustomClaim, key)
			}
		}
	case []any:
		for _, item := range typed {
			if err := validateCustomValue(key, item, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for mk, mv := range typed {
			if err := requireTrimmedNonEmpty("nested claim key", mk); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidCustomClaim, err)
			}
			if err := validateCustomValue(mk, mv, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func cloneMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneValue(v)
	}
	return dst
}

func cloneValue(val any) any {
	switch typed := val.(type) {
	case []string:
		return slices.Clone(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = cloneValue(item)
		}
		return out
	case map[string]any:
		return cloneMap(typed)
	case map[string]string:
		return maps.Clone(typed)
	default:
		return val
	}
}

func requireTrimmedNonEmpty(name, value string) error {
	if value == "" || strings.TrimSpace(value) != value || containsControlChar(value) {
		return fmt.Errorf("%s must be non-empty, free of leading/trailing whitespace, and free of control characters", name)
	}
	return nil
}
