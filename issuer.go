package gojwt

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// DefaultTokenIDPrefix is the default prefix used when generating jti claims.
	DefaultTokenIDPrefix = "jwt"
	// DefaultTokenTTL is the default lifetime for issued JWTs.
	DefaultTokenTTL = 15 * time.Minute
	// DefaultMaxTokenTTL is the default upper bound for issued JWT lifetimes.
	DefaultMaxTokenTTL = 1 * time.Hour
)

// IssuerConfig configures an Issuer backed by an explicit crypto.Signer.
type IssuerConfig struct {
	// Issuer is the exact "iss" claim written into issued tokens (required).
	Issuer string
	// Audience is the exact "aud" claim written into issued tokens (required).
	Audience string
	// KeyID is written into the JOSE header "kid" (required).
	KeyID string
	// Signer signs tokens asymmetrically (required).
	// Supported public key types: *rsa.PublicKey (2048..8192 bits), *ecdsa.PublicKey (P-256/P-384/P-521), ed25519.PublicKey.
	Signer crypto.Signer
	// HeaderType is the JOSE header "typ" value written into issued tokens.
	// Defaults to DefaultHeaderType ("at+jwt") when empty.
	HeaderType string
	// DefaultTTL is the default lifetime for issued tokens (defaults to DefaultTokenTTL).
	DefaultTTL time.Duration
	// MaxTTL caps issued token lifetimes (defaults to DefaultMaxTokenTTL).
	MaxTTL time.Duration
	// TokenIDPrefix is prepended to generated jti values as "<prefix>_<32 hex chars>"
	// when no custom WithIDGenerator is provided (defaults to DefaultTokenIDPrefix).
	// Must be 1 to 16 lowercase ASCII letters [a-z].
	TokenIDPrefix string
}

// IssuerFileConfig configures an Issuer loaded once from a single-key private JWKS file on disk.
type IssuerFileConfig struct {
	// PrivateJWKSFile is the path to an RFC 7517 JWKS JSON file containing exactly one private key (required).
	PrivateJWKSFile string
	// Issuer is the exact "iss" claim written into issued tokens (required).
	Issuer string
	// Audience is the exact "aud" claim written into issued tokens (required).
	Audience string
	// HeaderType is the JOSE header "typ" value written into issued tokens (defaults to DefaultHeaderType).
	HeaderType string
	// DefaultTTL is the default lifetime for issued tokens (defaults to DefaultTokenTTL).
	DefaultTTL time.Duration
	// MaxTTL caps issued token lifetimes (defaults to DefaultMaxTokenTTL).
	MaxTTL time.Duration
	// TokenIDPrefix is prepended to generated jti values (defaults to DefaultTokenIDPrefix).
	TokenIDPrefix string
}

// IssuerOption customizes Issuer construction.
type IssuerOption func(*Issuer)

// WithIssuerClock overrides the clock used for iat/nbf/exp generation (primarily for unit tests).
func WithIssuerClock(now func() time.Time) IssuerOption {
	return func(i *Issuer) {
		if now != nil {
			i.now = now
		}
	}
}

// WithIDGenerator overrides jti generation (for example, to plug in a custom ID format or deterministic test IDs).
func WithIDGenerator(gen func() (string, error)) IssuerOption {
	return func(i *Issuer) {
		if gen != nil {
			i.idGen = gen
		}
	}
}

// IssueRequest specifies the inputs for issuing a signed JWT.
type IssueRequest struct {
	// Subject is the required "sub" claim.
	Subject string
	// NotBefore optionally sets the "nbf" claim. Defaults to iat when zero.
	NotBefore time.Time
	// TTL optionally overrides the token lifetime for this call (must not exceed MaxTTL).
	// Defaults to Issuer's DefaultTTL when zero.
	TTL time.Duration
	// Custom optionally attaches additional non-registered claims to the JWT payload.
	// Keys must not collide with registered claims (iss, aud, sub, iat, nbf, exp, jti).
	Custom map[string]any
}

// IssuedToken bundles the signed compact JWT string with its UTC-normalized Claims.
type IssuedToken struct {
	Token  string
	Claims *Claims
}

// Issuer creates and signs asymmetric JWTs using a crypto.Signer.
type Issuer struct {
	issuer     string
	audience   string
	headerType string
	keyID      string
	signer     crypto.Signer
	method     jwt.SigningMethod
	defaultTTL time.Duration
	maxTTL     time.Duration
	now        func() time.Time
	idGen      func() (string, error)
}

// NewIssuer constructs an Issuer, deriving the signing algorithm from cfg.Signer
// and failing fast on incomplete or insecure configuration.
func NewIssuer(cfg IssuerConfig, opts ...IssuerOption) (*Issuer, error) {
	if err := requireTrimmedNonEmpty("issuer", cfg.Issuer); err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}
	if err := requireTrimmedNonEmpty("audience", cfg.Audience); err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}
	if err := ValidateKeyID(cfg.KeyID); err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}
	if cfg.Signer == nil {
		return nil, fmt.Errorf("invalid issuer config: signer is required")
	}

	headerType := cfg.HeaderType
	if headerType == "" {
		headerType = DefaultHeaderType
	}
	if err := requireTrimmedNonEmpty("header type", headerType); err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}

	pub := cfg.Signer.Public()
	if err := ValidatePublicKey(pub); err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}
	method, err := signingMethodForPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}

	maxTTL, defaultTTL, err := resolveTTLs(cfg.MaxTTL, cfg.DefaultTTL, DefaultMaxTokenTTL, DefaultTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer config: %w", err)
	}

	prefix := cfg.TokenIDPrefix
	if prefix == "" {
		prefix = DefaultTokenIDPrefix
	}
	if !isValidTokenIDPrefix(prefix) {
		return nil, fmt.Errorf("invalid issuer config: token id prefix %q must be 1 to 16 lowercase ASCII letters", prefix)
	}

	iss := &Issuer{
		issuer:     cfg.Issuer,
		audience:   cfg.Audience,
		headerType: headerType,
		keyID:      cfg.KeyID,
		signer:     cfg.Signer,
		method:     method,
		defaultTTL: defaultTTL,
		maxTTL:     maxTTL,
		now:        func() time.Time { return time.Now().UTC() },
		idGen:      func() (string, error) { return generateTokenID(prefix) },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(iss)
		}
	}
	return iss, nil
}

// NewIssuerFromJWKSFile reads a single-key private JWKS file once at startup,
// derives the signing algorithm from the key, and constructs a validated Issuer.
func NewIssuerFromJWKSFile(cfg IssuerFileConfig, opts ...IssuerOption) (*Issuer, error) {
	kid, signer, err := LoadSignerFromJWKSFile(cfg.PrivateJWKSFile)
	if err != nil {
		return nil, fmt.Errorf("load private JWKS file: %w", err)
	}
	return NewIssuer(IssuerConfig{
		Issuer:        cfg.Issuer,
		Audience:      cfg.Audience,
		KeyID:         kid,
		Signer:        signer,
		HeaderType:    cfg.HeaderType,
		DefaultTTL:    cfg.DefaultTTL,
		MaxTTL:        cfg.MaxTTL,
		TokenIDPrefix: cfg.TokenIDPrefix,
	}, opts...)
}

// Algorithm returns the JOSE "alg" identifier derived from the Issuer's signing key.
func (i *Issuer) Algorithm() string {
	if i == nil || i.method == nil {
		return ""
	}
	return i.method.Alg()
}

// KeyID returns the JOSE "kid" header value written into issued tokens.
func (i *Issuer) KeyID() string {
	if i == nil {
		return ""
	}
	return i.keyID
}

// Issue creates and signs a JWT for req.
func (i *Issuer) Issue(req IssueRequest) (*IssuedToken, error) {
	if i == nil || i.signer == nil || i.method == nil || i.now == nil || i.idGen == nil {
		return nil, fmt.Errorf("issuer is not initialized")
	}

	ttl, err := resolveRequestTTL(req.TTL, i.defaultTTL, i.maxTTL)
	if err != nil {
		return nil, fmt.Errorf("issue token: %w", err)
	}

	now := i.now().UTC()
	iat := time.Unix(now.Unix(), 0).UTC()

	nbf := iat
	if !req.NotBefore.IsZero() {
		nbf = time.Unix(req.NotBefore.UTC().Unix(), 0).UTC()
	}
	exp := nbf.Add(ttl).UTC()
	exp = time.Unix(exp.Unix(), 0).UTC()

	jti, err := i.idGen()
	if err != nil {
		return nil, fmt.Errorf("generate jti: %w", err)
	}

	claims := &Claims{
		Issuer:    i.issuer,
		Audience:  i.audience,
		Subject:   req.Subject,
		IssuedAt:  iat,
		NotBefore: nbf,
		ExpiresAt: exp,
		ID:        jti,
		Custom:    cloneMap(req.Custom),
	}
	if err := ValidateClaims(claims); err != nil {
		return nil, fmt.Errorf("validate token claims: %w", err)
	}

	mapClaims := make(jwt.MapClaims, 7+len(claims.Custom))
	for k, v := range claims.Custom {
		mapClaims[k] = cloneValue(v)
	}
	mapClaims["iss"] = claims.Issuer
	mapClaims["aud"] = claims.Audience
	mapClaims["sub"] = claims.Subject
	mapClaims["iat"] = claims.IssuedAt.Unix()
	mapClaims["nbf"] = claims.NotBefore.Unix()
	mapClaims["exp"] = claims.ExpiresAt.Unix()
	mapClaims["jti"] = claims.ID

	token := jwt.NewWithClaims(i.method, mapClaims)
	token.Header["typ"] = i.headerType
	token.Header["kid"] = i.keyID

	signed, err := token.SignedString(i.signer)
	if err != nil {
		return nil, fmt.Errorf("sign token: %w", err)
	}
	if len(signed) > MaxTokenBytes {
		return nil, fmt.Errorf("%w: issued token exceeds max %d bytes", ErrTokenTooLarge, MaxTokenBytes)
	}

	return &IssuedToken{
		Token:  signed,
		Claims: claims.Clone(),
	}, nil
}

func generateTokenID(prefix string) (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(buf[:]), nil
}

func resolveTTLs(maxTTL, defaultTTL, fallbackMax, fallbackDefault time.Duration) (time.Duration, time.Duration, error) {
	if maxTTL < 0 {
		return 0, 0, fmt.Errorf("max token TTL must not be negative")
	}
	if maxTTL == 0 {
		maxTTL = fallbackMax
	}
	if defaultTTL < 0 {
		return 0, 0, fmt.Errorf("default token TTL must not be negative")
	}
	if defaultTTL == 0 {
		defaultTTL = fallbackDefault
	}
	if defaultTTL > maxTTL {
		return 0, 0, fmt.Errorf("default token TTL %s exceeds max %s", defaultTTL, maxTTL)
	}
	return maxTTL, defaultTTL, nil
}

func resolveRequestTTL(requested, defaultTTL, maxTTL time.Duration) (time.Duration, error) {
	if requested < 0 {
		return 0, fmt.Errorf("token TTL must not be negative")
	}
	if requested == 0 {
		return defaultTTL, nil
	}
	if requested > maxTTL {
		return 0, fmt.Errorf("token TTL %s exceeds max %s", requested, maxTTL)
	}
	return requested, nil
}

func isValidTokenIDPrefix(prefix string) bool {
	if len(prefix) < 1 || len(prefix) > 16 {
		return false
	}
	for i := range len(prefix) {
		c := prefix[i]
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}
