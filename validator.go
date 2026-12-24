package gojwt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// MaxTokenBytes limits raw JWT size before base64 decoding or JSON parsing.
	MaxTokenBytes = 16 * 1024
	// DefaultLeeway is the default clock-skew tolerance for iat/nbf/exp validation.
	DefaultLeeway = 30 * time.Second
	// MaxLeeway caps caller-configured clock-skew tolerance to avoid disabling exp/nbf checks.
	MaxLeeway = 2 * time.Minute
)

var supportedAsymmetricAlgorithms = map[string]struct{}{
	"RS256":     {},
	"ES256":     {},
	"ES384":     {},
	"ES512":     {},
	"EdDSA":     {},
	"ML-DSA-44": {},
	"ML-DSA-65": {},
	"ML-DSA-87": {},
}

var allowedJOSEHeaders = map[string]struct{}{
	"alg": {},
	"typ": {},
	"kid": {},
}

// ClaimsChecker is an optional hook invoked after stateless JWT validation succeeds.
// Use it to enforce domain-specific claim rules, live revocation (jti), or principal status.
type ClaimsChecker func(ctx context.Context, claims *Claims) error

// ValidatorConfig configures a Validator.
type ValidatorConfig struct {
	// Issuer is the exact expected "iss" claim (required).
	Issuer string
	// Audience is the exact expected "aud" claim (required).
	Audience string
	// KeyProvider resolves public verification keys by JOSE header "kid" (required).
	KeyProvider KeyProvider
	// HeaderType is the exact expected JOSE header "typ" value.
	// Defaults to DefaultHeaderType ("at+jwt") when empty.
	HeaderType string
	// AllowedAlgorithms restricts accepted JOSE "alg" values.
	// Defaults to RS256, ES256, ES384, ES512, EdDSA, ML-DSA-44, ML-DSA-65, and ML-DSA-87.
	// Symmetric (HS*) and "none" are always rejected.
	AllowedAlgorithms []string
	// Leeway is the clock-skew tolerance applied to iat, nbf, and exp.
	// Defaults to DefaultLeeway (30s) when zero. Must be between 0 and MaxLeeway (2m).
	// Use WithZeroLeeway() for strict zero-second leeway.
	Leeway time.Duration
	// RequiredClaims optionally lists custom claim keys that must be present and non-nil in every token.
	RequiredClaims []string
	// ClaimsChecker is an optional callback for domain validation or live revocation/status checks.
	// Without it, Validator performs stateless cryptographic and claims validation only.
	ClaimsChecker ClaimsChecker
}

// ValidatorOption customizes Validator construction.
type ValidatorOption func(*Validator)

// WithValidatorClock overrides the clock used for iat/nbf/exp validation (primarily for unit tests).
func WithValidatorClock(now func() time.Time) ValidatorOption {
	return func(v *Validator) {
		if now != nil {
			v.now = now
		}
	}
}

// WithZeroLeeway configures strict zero-second clock-skew tolerance for iat, nbf, and exp validation.
func WithZeroLeeway() ValidatorOption {
	return func(v *Validator) {
		v.leeway = 0
	}
}

// Validator verifies asymmetric JWTs and returns validated, UTC-normalized Claims.
type Validator struct {
	issuer            string
	audience          string
	headerType        string
	keyProvider       KeyProvider
	allowedAlgorithms []string
	allowedAlgSet     map[string]struct{}
	leeway            time.Duration
	requiredClaims    []string
	claimsChecker     ClaimsChecker
	now               func() time.Time
}

// NewValidator constructs a Validator and fails fast on insecure or incomplete configuration.
func NewValidator(cfg ValidatorConfig, opts ...ValidatorOption) (*Validator, error) {
	if err := requireTrimmedNonEmpty("issuer", cfg.Issuer); err != nil {
		return nil, fmt.Errorf("invalid validator config: %w", err)
	}
	if err := requireTrimmedNonEmpty("audience", cfg.Audience); err != nil {
		return nil, fmt.Errorf("invalid validator config: %w", err)
	}
	if cfg.KeyProvider == nil {
		return nil, fmt.Errorf("invalid validator config: key provider is required")
	}

	headerType := cfg.HeaderType
	if headerType == "" {
		headerType = DefaultHeaderType
	}
	if err := requireTrimmedNonEmpty("header type", headerType); err != nil {
		return nil, fmt.Errorf("invalid validator config: %w", err)
	}

	if cfg.Leeway < 0 {
		return nil, fmt.Errorf("invalid validator config: leeway must not be negative")
	}
	leeway := cfg.Leeway
	if leeway == 0 {
		leeway = DefaultLeeway
	}
	if leeway > MaxLeeway {
		return nil, fmt.Errorf("invalid validator config: leeway %s exceeds maximum %s", leeway, MaxLeeway)
	}

	var algs []string
	if cfg.AllowedAlgorithms == nil {
		algs = []string{"RS256", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	} else {
		if len(cfg.AllowedAlgorithms) == 0 {
			return nil, fmt.Errorf("invalid validator config: allowed algorithms must not be empty")
		}
		algs = slices.Clone(cfg.AllowedAlgorithms)
	}
	algSet := make(map[string]struct{}, len(algs))
	for _, alg := range algs {
		if _, ok := supportedAsymmetricAlgorithms[alg]; !ok {
			return nil, fmt.Errorf("invalid validator config: %w: %q", ErrInvalidAlgorithm, alg)
		}
		algSet[alg] = struct{}{}
	}

	var requiredClaims []string
	if len(cfg.RequiredClaims) > 0 {
		seen := make(map[string]struct{}, len(cfg.RequiredClaims))
		requiredClaims = make([]string, 0, len(cfg.RequiredClaims))
		for _, key := range cfg.RequiredClaims {
			if err := requireTrimmedNonEmpty("required claim", key); err != nil {
				return nil, fmt.Errorf("invalid validator config: %w", err)
			}
			if _, reserved := registeredClaimNames[key]; reserved {
				continue
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			requiredClaims = append(requiredClaims, key)
		}
	}

	v := &Validator{
		issuer:            cfg.Issuer,
		audience:          cfg.Audience,
		headerType:        headerType,
		keyProvider:       cfg.KeyProvider,
		allowedAlgorithms: algs,
		allowedAlgSet:     algSet,
		leeway:            leeway,
		requiredClaims:    requiredClaims,
		claimsChecker:     cfg.ClaimsChecker,
		now:               func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}

	return v, nil
}

// ExtractBearerToken strictly extracts a bearer token from an Authorization header value.
// It expects exactly "Bearer <token>" (case-insensitive scheme) with no control characters
// or leading/trailing whitespace.
func ExtractBearerToken(authorizationHeader string) (string, error) {
	if authorizationHeader == "" {
		return "", ErrMissingToken
	}
	if strings.TrimSpace(authorizationHeader) != authorizationHeader || containsControlChar(authorizationHeader) {
		return "", fmt.Errorf("%w: malformed authorization header", ErrInvalidHeader)
	}
	parts := strings.Split(authorizationHeader, " ")
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", fmt.Errorf("%w: authorization header must be 'Bearer <token>'", ErrInvalidHeader)
	}
	return parts[1], nil
}

// ValidateRequest extracts and validates the Authorization header from r.
// Duplicate Authorization headers are rejected to prevent header smuggling.
func (v *Validator) ValidateRequest(r *http.Request) (*Claims, error) {
	if v == nil || v.keyProvider == nil || v.now == nil {
		return nil, fmt.Errorf("validator is not initialized")
	}
	if r == nil {
		return nil, fmt.Errorf("%w: request must not be nil", ErrMissingToken)
	}
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return nil, ErrMissingToken
	}
	if len(values) > 1 {
		return nil, fmt.Errorf("%w: multiple Authorization headers are not allowed", ErrInvalidHeader)
	}
	return v.ValidateAuthorizationHeader(r.Context(), values[0])
}

// ValidateAuthorizationHeader extracts a bearer token from header and validates it.
func (v *Validator) ValidateAuthorizationHeader(ctx context.Context, header string) (*Claims, error) {
	if v == nil || v.keyProvider == nil || v.now == nil {
		return nil, fmt.Errorf("validator is not initialized")
	}
	token, err := ExtractBearerToken(header)
	if err != nil {
		return nil, err
	}
	return v.ValidateToken(ctx, token)
}

// ValidateToken cryptographically verifies rawToken and enforces all JOSE header,
// standard claim, and configured custom claim rules. Error messages never include the raw token string.
func (v *Validator) ValidateToken(ctx context.Context, rawToken string) (*Claims, error) {
	if v == nil || v.keyProvider == nil || v.now == nil {
		return nil, fmt.Errorf("validator is not initialized")
	}
	if ctx == nil {
		return nil, fmt.Errorf("context must not be nil")
	}
	if rawToken == "" {
		return nil, ErrMissingToken
	}
	if len(rawToken) > MaxTokenBytes {
		return nil, fmt.Errorf("%w: max %d bytes", ErrTokenTooLarge, MaxTokenBytes)
	}
	if containsControlChar(rawToken) {
		return nil, fmt.Errorf("%w: token must not contain control characters", ErrInvalidHeader)
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: token must have three dot-separated segments", ErrInvalidHeader)
	}

	headerJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url header", ErrInvalidHeader)
	}
	if err := rejectDuplicateJSONKeys(headerJSON); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}

	payloadJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url payload", ErrInvalidHeader)
	}
	if err := rejectDuplicateJSONKeys(payloadJSON); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMissingClaim, err)
	}

	if _, err := base64.RawURLEncoding.Strict().DecodeString(parts[2]); err != nil {
		return nil, fmt.Errorf("%w: invalid base64url signature", ErrInvalidSignature)
	}

	mapClaims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(
		rawToken,
		mapClaims,
		func(t *jwt.Token) (any, error) {
			return v.resolveAndVerifyHeader(ctx, t)
		},
		jwt.WithValidMethods(v.allowedAlgorithms),
		jwt.WithJSONNumber(),
		jwt.WithoutClaimsValidation(),
	)
	if err != nil || parsed == nil || !parsed.Valid {
		return nil, classifyParseError(err)
	}

	claims, err := parseStrictClaims(mapClaims)
	if err != nil {
		return nil, err
	}

	if claims.Issuer != v.issuer {
		return nil, fmt.Errorf("%w: unexpected issuer", ErrInvalidIssuer)
	}
	if claims.Audience != v.audience {
		return nil, fmt.Errorf("%w: unexpected audience", ErrInvalidAudience)
	}

	for _, key := range v.requiredClaims {
		val, exists := claims.Custom[key]
		if !exists || val == nil {
			return nil, fmt.Errorf("%w: missing required claim %q", ErrMissingClaim, key)
		}
	}

	if err := ValidateClaims(claims); err != nil {
		return nil, err
	}

	now := v.now().UTC()
	if claims.IssuedAt.After(now.Add(v.leeway)) {
		return nil, fmt.Errorf("%w: iat is in the future", ErrInvalidIssuedAt)
	}
	if claims.NotBefore.After(now.Add(v.leeway)) {
		return nil, ErrTokenNotYetValid
	}
	if !now.Add(-v.leeway).Before(claims.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	if v.claimsChecker != nil {
		if err := v.claimsChecker(ctx, claims.Clone()); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrClaimsRejected, err)
		}
	}

	return claims.Clone(), nil
}

func (v *Validator) resolveAndVerifyHeader(ctx context.Context, t *jwt.Token) (any, error) {
	if t == nil || t.Header == nil {
		return nil, fmt.Errorf("%w: missing JOSE header", ErrInvalidHeader)
	}

	typ, ok := t.Header["typ"].(string)
	if !ok || typ != v.headerType {
		return nil, fmt.Errorf("%w: typ must be %q", ErrInvalidHeader, v.headerType)
	}

	for k := range t.Header {
		if _, allowed := allowedJOSEHeaders[k]; !allowed {
			return nil, fmt.Errorf("%w: unsupported JOSE header %q", ErrInvalidHeader, k)
		}
	}

	alg, ok := t.Header["alg"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing alg header", ErrInvalidAlgorithm)
	}
	if _, allowed := v.allowedAlgSet[alg]; !allowed {
		return nil, fmt.Errorf("%w: algorithm %q is not allowed", ErrInvalidAlgorithm, alg)
	}

	kid, ok := t.Header["kid"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: missing kid header", ErrInvalidHeader)
	}
	if err := ValidateKeyID(kid); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}

	pub, err := v.keyProvider.ResolveKey(ctx, kid)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("resolve signing key: %w", err)
		}
		return nil, fmt.Errorf("%w: %w", ErrUnknownKey, err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAlgorithm, err)
	}
	if err := validateAlgMatchesKey(alg, pub); err != nil {
		return nil, err
	}

	return pub, nil
}

func parseStrictClaims(raw jwt.MapClaims) (*Claims, error) {
	iss, err := requireStringClaim(raw, "iss")
	if err != nil {
		return nil, err
	}
	aud, err := requireStringClaim(raw, "aud")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAudience, err)
	}
	sub, err := requireStringClaim(raw, "sub")
	if err != nil {
		return nil, err
	}
	jti, err := requireStringClaim(raw, "jti")
	if err != nil {
		return nil, err
	}
	iat, err := requireUnixTimeClaim(raw, "iat")
	if err != nil {
		return nil, err
	}
	nbf, err := requireUnixTimeClaim(raw, "nbf")
	if err != nil {
		return nil, err
	}
	exp, err := requireUnixTimeClaim(raw, "exp")
	if err != nil {
		return nil, err
	}

	var custom map[string]any
	for k, v := range raw {
		if _, reserved := registeredClaimNames[k]; reserved {
			continue
		}
		if custom == nil {
			custom = make(map[string]any)
		}
		custom[k] = cloneValue(v)
	}

	return &Claims{
		Issuer:    iss,
		Audience:  aud,
		Subject:   sub,
		IssuedAt:  iat.UTC(),
		NotBefore: nbf.UTC(),
		ExpiresAt: exp.UTC(),
		ID:        jti,
		Custom:    custom,
	}, nil
}

func requireStringClaim(raw jwt.MapClaims, key string) (string, error) {
	val, exists := raw[key]
	if !exists || val == nil {
		return "", fmt.Errorf("%w: missing %q", ErrMissingClaim, key)
	}
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("%w: %q must be a string", ErrMissingClaim, key)
	}
	return s, nil
}

func requireUnixTimeClaim(raw jwt.MapClaims, key string) (time.Time, error) {
	val, exists := raw[key]
	if !exists || val == nil {
		return time.Time{}, fmt.Errorf("%w: missing %q", ErrMissingClaim, key)
	}
	num, ok := val.(json.Number)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: %q must be an integer unix timestamp", ErrMissingClaim, key)
	}
	sec, err := num.Int64()
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %q must be an integer unix timestamp", ErrMissingClaim, key)
	}
	return time.Unix(sec, 0).UTC(), nil
}

func classifyParseError(err error) error {
	if err == nil {
		return ErrInvalidSignature
	}
	for _, sentinel := range []error{
		ErrInvalidHeader,
		ErrInvalidAlgorithm,
		ErrUnknownKey,
		ErrInvalidSignature,
		context.Canceled,
		context.DeadlineExceeded,
	} {
		if errors.Is(err, sentinel) {
			return err
		}
	}
	if errors.Is(err, jwt.ErrTokenSignatureInvalid) {
		if strings.Contains(err.Error(), "signing method ") {
			return fmt.Errorf("%w: %w", ErrInvalidAlgorithm, err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if errors.Is(err, jwt.ErrSignatureInvalid) {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if errors.Is(err, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if errors.Is(err, jwt.ErrTokenMalformed) {
		return fmt.Errorf("%w: malformed token", ErrInvalidHeader)
	}
	return fmt.Errorf("%w: token verification failed", ErrInvalidSignature)
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
