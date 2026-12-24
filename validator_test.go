package gojwt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "https://auth.example.com"
	testAudience = "example-api"
	testKeyID    = "key-1"
)

func testNow() time.Time {
	return time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
}

func generateEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

func baseMapClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss":    testIssuer,
		"aud":    testAudience,
		"sub":    "user-123",
		"iat":    now.Unix(),
		"nbf":    now.Unix(),
		"exp":    now.Add(15 * time.Minute).Unix(),
		"jti":    "jwt_0123456789abcdef",
		"org_id": "org-789",
		"roles":  []string{"admin"},
	}
}

func signToken(t *testing.T, method jwt.SigningMethod, key any, kid, typ string, extraHeader map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	if typ != "" {
		tok.Header["typ"] = typ
	}
	if kid != "" {
		tok.Header["kid"] = kid
	}
	for k, v := range extraHeader {
		tok.Header[k] = v
	}
	signed, err := tok.SignedString(key)
	require.NoError(t, err)
	return signed
}

func newTestValidator(t *testing.T, pub crypto.PublicKey, opts ...func(*ValidatorConfig)) *Validator {
	t.Helper()
	kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	require.NoError(t, err)
	cfg := ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	v, err := NewValidator(cfg, WithValidatorClock(testNow))
	require.NoError(t, err)
	return v
}

func TestValidateToken_SupportedAlgorithms(t *testing.T) {
	now := testNow()

	edPub, edPriv := generateEd25519(t)

	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521Priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	mldsa44Priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa65Priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87Priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	cases := []struct {
		name   string
		method jwt.SigningMethod
		pub    crypto.PublicKey
		priv   crypto.Signer
	}{
		{"EdDSA", jwt.SigningMethodEdDSA, edPub, edPriv},
		{"ES256", jwt.SigningMethodES256, &p256Priv.PublicKey, p256Priv},
		{"ES384", jwt.SigningMethodES384, &p384Priv.PublicKey, p384Priv},
		{"ES512", jwt.SigningMethodES512, &p521Priv.PublicKey, p521Priv},
		{"RS256", jwt.SigningMethodRS256, &rsaPriv.PublicKey, rsaPriv},
		{"ML-DSA-44", signingMethodMLDSA44, mldsa44Priv.PublicKey(), mldsa44Priv},
		{"ML-DSA-65", signingMethodMLDSA65, mldsa65Priv.PublicKey(), mldsa65Priv},
		{"ML-DSA-87", signingMethodMLDSA87, mldsa87Priv.PublicKey(), mldsa87Priv},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newTestValidator(t, tc.pub)
			tok := signToken(t, tc.method, tc.priv, testKeyID, DefaultHeaderType, nil, baseMapClaims(now))

			claims, err := v.ValidateToken(context.Background(), tok)
			require.NoError(t, err)
			assert.Equal(t, testIssuer, claims.Issuer)
			assert.Equal(t, testAudience, claims.Audience)
			assert.Equal(t, "user-123", claims.Subject)
			assert.Equal(t, "jwt_0123456789abcdef", claims.ID)
			assert.Equal(t, time.UTC, claims.IssuedAt.Location())
			assert.Equal(t, time.UTC, claims.NotBefore.Location())
			assert.Equal(t, time.UTC, claims.ExpiresAt.Location())

			orgID, ok := claims.GetString("org_id")
			require.True(t, ok)
			assert.Equal(t, "org-789", orgID)

			roles, ok := claims.GetStringSlice("roles")
			require.True(t, ok)
			assert.Equal(t, []string{"admin"}, roles)
		})
	}
}

func TestValidateToken_SecurityAndClaimRejections(t *testing.T) {
	now := testNow()
	pub, priv := generateEd25519(t)
	_, otherPriv := generateEd25519(t)
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	v := newTestValidator(t, pub)
	p384Validator := newTestValidator(t, &p384Priv.PublicKey)

	tests := []struct {
		name    string
		val     *Validator
		tokenFn func() string
		wantErr error
	}{
		{
			name:    "empty token",
			val:     v,
			tokenFn: func() string { return "" },
			wantErr: ErrMissingToken,
		},
		{
			name:    "oversized token",
			val:     v,
			tokenFn: func() string { return strings.Repeat("a", MaxTokenBytes+1) },
			wantErr: ErrTokenTooLarge,
		},
		{
			name:    "not three segments",
			val:     v,
			tokenFn: func() string { return "abc.def" },
			wantErr: ErrInvalidHeader,
		},
		{
			name: "wrong typ header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, "JWT", nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "missing kid header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, "", DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "unknown kid header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, "other-key", DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrUnknownKey,
		},
		{
			name: "whitespace kid header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, " key-1 ", DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "overlong kid header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, strings.Repeat("k", MaxKeyIDBytes+1), DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "forbidden crit header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"crit": []string{"exp"}}, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "forbidden jku header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"jku": "https://evil.example/jwks"}, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "forbidden jwk header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"jwk": map[string]any{"kty": "OKP"}}, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "forbidden x5u header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"x5u": "https://evil.example/cert"}, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "forbidden x5c header",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"x5c": []string{"cert"}}, baseMapClaims(now))
			},
			wantErr: ErrInvalidHeader,
		},
		{
			name: "alg none rejected",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, testKeyID, DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidAlgorithm,
		},
		{
			name: "HS256 symmetric token rejected",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodHS256, []byte("secret"), testKeyID, DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidAlgorithm,
		},
		{
			name: "ES256 header with P-384 key rejected",
			val:  p384Validator,
			tokenFn: func() string {
				tok := jwt.NewWithClaims(jwt.SigningMethodES384, baseMapClaims(now))
				tok.Header["typ"] = DefaultHeaderType
				tok.Header["kid"] = testKeyID
				tok.Header["alg"] = "ES256"
				signed, err := tok.SignedString(p384Priv)
				require.NoError(t, err)
				return signed
			},
			wantErr: ErrInvalidAlgorithm,
		},
		{
			name: "wrong signature",
			val:  v,
			tokenFn: func() string {
				return signToken(t, jwt.SigningMethodEdDSA, otherPriv, testKeyID, DefaultHeaderType, nil, baseMapClaims(now))
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "expired token",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["exp"] = now.Add(-1 * time.Minute).Unix()
				c["nbf"] = now.Add(-10 * time.Minute).Unix()
				c["iat"] = now.Add(-10 * time.Minute).Unix()
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrTokenExpired,
		},
		{
			name: "future nbf token",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["nbf"] = now.Add(2 * time.Minute).Unix()
				c["exp"] = now.Add(10 * time.Minute).Unix()
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrTokenNotYetValid,
		},
		{
			name: "future iat token",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["iat"] = now.Add(2 * time.Minute).Unix()
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrInvalidIssuedAt,
		},
		{
			name: "nbf equals exp rejected",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["nbf"] = now.Unix()
				c["exp"] = now.Unix()
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrMissingClaim,
		},
		{
			name: "wrong issuer",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["iss"] = "https://other.example"
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrInvalidIssuer,
		},
		{
			name: "wrong audience",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["aud"] = "other-api"
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrInvalidAudience,
		},
		{
			name: "array audience rejected",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["aud"] = []string{testAudience}
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrInvalidAudience,
		},
		{
			name: "whitespace-only sub rejected",
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				c["sub"] = "   "
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: ErrMissingClaim,
		},
	}

	// Add missing-claim checks for every required standard claim.
	for _, field := range []string{"iss", "aud", "sub", "jti", "iat", "nbf", "exp"} {
		wantErr := ErrMissingClaim
		if field == "aud" {
			wantErr = ErrInvalidAudience
		}
		tests = append(tests, struct {
			name    string
			val     *Validator
			tokenFn func() string
			wantErr error
		}{
			name: "missing claim " + field,
			val:  v,
			tokenFn: func() string {
				c := baseMapClaims(now)
				delete(c, field)
				return signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
			},
			wantErr: wantErr,
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.tokenFn()
			claims, err := tc.val.ValidateToken(context.Background(), raw)
			assert.Nil(t, claims)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.wantErr)
			if raw != "" {
				assert.NotContains(t, err.Error(), raw, "error must never leak raw JWT")
			}
		})
	}
}

func TestValidateToken_RequiredClaimsClaimsCheckerAndCustomHeaderType(t *testing.T) {
	now := testNow()
	pub, priv := generateEd25519(t)

	errRevoked := errors.New("token revoked")
	v := newTestValidator(t, pub, func(c *ValidatorConfig) {
		c.HeaderType = "JWT"
		c.RequiredClaims = []string{"org_id", "roles"}
		c.ClaimsChecker = func(_ context.Context, claims *Claims) error {
			if claims.ID == "revoked" {
				return errRevoked
			}
			return nil
		}
	})

	// Missing required custom claim -> ErrMissingClaim.
	missingCustom := baseMapClaims(now)
	delete(missingCustom, "org_id")
	tokMissing := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, "JWT", nil, missingCustom)
	_, err := v.ValidateToken(context.Background(), tokMissing)
	assert.ErrorIs(t, err, ErrMissingClaim)

	// Revoked token rejected by ClaimsChecker.
	revClaims := baseMapClaims(now)
	revClaims["jti"] = "revoked"
	revTok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, "JWT", nil, revClaims)
	_, err = v.ValidateToken(context.Background(), revTok)
	assert.ErrorIs(t, err, errRevoked)

	// Valid token with custom HeaderType succeeds.
	okTok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, "JWT", nil, baseMapClaims(now))
	claims, err := v.ValidateToken(context.Background(), okTok)
	require.NoError(t, err)
	assert.Equal(t, "user-123", claims.Subject)
}

func TestNewStaticKeyProvider_RejectsWeakOrInvalidKeys(t *testing.T) {
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	var nilRSA *rsa.PublicKey
	_, err = NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: nilRSA})
	require.Error(t, err)

	_, err = NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: &weakRSA.PublicKey})
	require.Error(t, err)

	_, err = NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: []byte("hmac-secret")})
	require.Error(t, err)

	_, err = NewStaticKeyProvider(map[string]crypto.PublicKey{})
	require.Error(t, err)

	_, err = NewStaticKeyProvider(map[string]crypto.PublicKey{" bad ": &weakRSA.PublicKey})
	require.Error(t, err)
}

func TestNewValidator_ConfigValidation(t *testing.T) {
	pub, _ := generateEd25519(t)
	kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	require.NoError(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: "", Audience: testAudience, KeyProvider: kp})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: " ", KeyProvider: kp})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: nil})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: kp, HeaderType: " JWT "})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: kp, Leeway: -1 * time.Second})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: kp, Leeway: MaxLeeway + time.Second})
	require.Error(t, err)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: kp, AllowedAlgorithms: []string{"HS256"}})
	require.ErrorIs(t, err, ErrInvalidAlgorithm)

	_, err = NewValidator(ValidatorConfig{Issuer: testIssuer, Audience: testAudience, KeyProvider: kp, RequiredClaims: []string{" bad "}})
	require.Error(t, err)
}

func TestValidateRequest_DuplicateAuthorizationHeadersAndExtractBearer(t *testing.T) {
	pub, priv := generateEd25519(t)
	v := newTestValidator(t, pub)
	tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, baseMapClaims(testNow()))

	req := httptest.NewRequest(http.MethodGet, "/v1/resources", nil)
	req.Header.Add("Authorization", "Bearer "+tok)
	req.Header.Add("Authorization", "Bearer "+tok)
	_, err := v.ValidateRequest(req)
	assert.ErrorIs(t, err, ErrInvalidHeader)

	_, err = v.ValidateRequest(nil)
	assert.ErrorIs(t, err, ErrMissingToken)

	for _, bad := range []string{
		"",
		"Basic abc",
		"Bearer",
		"Bearer ",
		"Bearer a b",
		"Bearer tok\n",
		" Bearer tok",
	} {
		_, err := ExtractBearerToken(bad)
		require.Error(t, err, "expected error for %q", bad)
	}

	got, err := ExtractBearerToken("bearer " + tok)
	require.NoError(t, err)
	assert.Equal(t, tok, got)
}

func TestContextWrappingAndImmutability(t *testing.T) {
	_, ok := ClaimsFromContext(context.Background())
	assert.False(t, ok)

	orig := &Claims{
		Issuer:    testIssuer,
		Audience:  testAudience,
		Subject:   "user-1",
		IssuedAt:  testNow(),
		NotBefore: testNow(),
		ExpiresAt: testNow().Add(time.Minute),
		ID:        "jwt_1",
		Custom: map[string]any{
			"roles": []string{"admin"},
		},
	}

	ctx := WithClaims(context.Background(), orig)
	// Mutating original must not affect stored claims.
	orig.Custom["roles"].([]string)[0] = "tampered"

	got, ok := ClaimsFromContext(ctx)
	require.True(t, ok)
	roles, ok := got.GetStringSlice("roles")
	require.True(t, ok)
	assert.Equal(t, []string{"admin"}, roles)

	// Mutating returned slice must not affect subsequent reads.
	roles[0] = "mutated"
	got2, ok := ClaimsFromContext(ctx)
	require.True(t, ok)
	roles2, ok := got2.GetStringSlice("roles")
	require.True(t, ok)
	assert.Equal(t, []string{"admin"}, roles2)

	// Passing nil explicitly clears outer context claims.
	cleared := WithClaims(ctx, nil)
	got3, ok := ClaimsFromContext(cleared)
	assert.False(t, ok)
	assert.Nil(t, got3)
}

func TestMiddleware_ServeHTTPWrapAndCustomErrorHandler(t *testing.T) {
	pub, priv := generateEd25519(t)
	v := newTestValidator(t, pub)
	tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, baseMapClaims(testNow()))

	_, err := NewMiddleware(MiddlewareConfig{})
	require.Error(t, err)

	var logBuf bytes.Buffer
	testLogger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	mw, err := NewMiddleware(MiddlewareConfig{
		Validator: v,
		Logger:    testLogger,
		Skip: func(r *http.Request) bool {
			return r.Method == http.MethodGet && r.URL.Path == "/live"
		},
	})
	require.NoError(t, err)

	var seenClaims *Claims
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := ClaimsFromContext(r.Context())
		seenClaims = c
		w.WriteHeader(http.StatusOK)
	})

	// Missing token -> 401 + WWW-Authenticate: Bearer + go-api-kit JSON body (status only, no text/details).
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resources?secret=do-not-log", nil), handler)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, float64(http.StatusUnauthorized), body["status"])
	assert.Equal(t, "", body["title"])
	_, hasDetails := body["details"]
	assert.False(t, hasDetails, "default go-api-kit error must not include detail text")

	// Troubleshooting log records error_type, error, method, path, and never query secrets.
	logOut := logBuf.String()
	assert.Contains(t, logOut, `"error_type":"missing_token"`)
	assert.Contains(t, logOut, `"path":"/v1/resources"`)
	assert.NotContains(t, logOut, "do-not-log")

	// Invalid token logs error without leaking raw JWT.
	logBuf.Reset()
	badTok := tok[:len(tok)-4] + "AAAA"
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "/v1/resources", nil)
	reqBad.Header.Set("Authorization", "Bearer "+badTok)
	mw.ServeHTTP(recBad, reqBad, handler)
	assert.Equal(t, http.StatusUnauthorized, recBad.Code)
	assert.Contains(t, logBuf.String(), `"error_type":"invalid_signature"`)
	assert.NotContains(t, logBuf.String(), badTok)

	// Valid token -> 200 with claims in context.
	seenClaims = nil
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/resources", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	mw.ServeHTTP(rec, req, handler)
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, seenClaims)
	assert.Equal(t, "user-123", seenClaims.Subject)
	orgID, ok := seenClaims.GetString("org_id")
	require.True(t, ok)
	assert.Equal(t, "org-789", orgID)

	// Skipped route -> 200 without token.
	seenClaims = nil
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/live", nil), handler)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Nil(t, seenClaims)

	// Wrap works identically for standard net/http.
	wrapped := mw.Wrap(handler)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/resources", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	wrapped.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, seenClaims)

	// Custom ErrorHandler receives error type and underlying error after WWW-Authenticate is set.
	var capturedType ErrorType
	var capturedErr error
	customMW, err := NewMiddleware(MiddlewareConfig{
		Validator: v,
		Logger:    testLogger,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, errType ErrorType, err error) {
			capturedType = errType
			capturedErr = err
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("custom unauthorized"))
		},
	})
	require.NoError(t, err)

	rec = httptest.NewRecorder()
	customMW.Wrap(handler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resources", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
	assert.Equal(t, "custom unauthorized", rec.Body.String())
	assert.Equal(t, ErrorTypeMissingToken, capturedType)
	assert.ErrorIs(t, capturedErr, ErrMissingToken)
}

func TestClassifyError(t *testing.T) {
	assert.Equal(t, ErrorType(""), ClassifyError(nil))
	assert.Equal(t, ErrorTypeMissingToken, ClassifyError(ErrMissingToken))
	assert.Equal(t, ErrorTypeTokenTooLarge, ClassifyError(ErrTokenTooLarge))
	assert.Equal(t, ErrorTypeInvalidHeader, ClassifyError(ErrInvalidHeader))
	assert.Equal(t, ErrorTypeInvalidAlgorithm, ClassifyError(ErrInvalidAlgorithm))
	assert.Equal(t, ErrorTypeUnknownKey, ClassifyError(ErrUnknownKey))
	assert.Equal(t, ErrorTypeInvalidSignature, ClassifyError(ErrInvalidSignature))
	assert.Equal(t, ErrorTypeTokenExpired, ClassifyError(ErrTokenExpired))
	assert.Equal(t, ErrorTypeTokenNotYetValid, ClassifyError(ErrTokenNotYetValid))
	assert.Equal(t, ErrorTypeInvalidIssuedAt, ClassifyError(ErrInvalidIssuedAt))
	assert.Equal(t, ErrorTypeInvalidIssuer, ClassifyError(ErrInvalidIssuer))
	assert.Equal(t, ErrorTypeInvalidAudience, ClassifyError(ErrInvalidAudience))
	assert.Equal(t, ErrorTypeMissingClaim, ClassifyError(ErrMissingClaim))
	assert.Equal(t, ErrorTypeInvalidCustomClaim, ClassifyError(ErrInvalidCustomClaim))
	assert.Equal(t, ErrorTypeClaimsRejected, ClassifyError(ErrClaimsRejected))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(context.Canceled))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(errors.New("unexpected")))
}

type contextCapturingKeyProvider struct {
	gotCtx context.Context
	pub    crypto.PublicKey
	err    error
}

func (p *contextCapturingKeyProvider) ResolveKey(ctx context.Context, _ string) (crypto.PublicKey, error) {
	p.gotCtx = ctx
	if p.err != nil {
		return nil, p.err
	}
	return p.pub, nil
}

func TestStaticKeyProvider_ResolveKeyContext(t *testing.T) {
	pub, _ := generateEd25519(t)
	kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	require.NoError(t, err)

	// Nil context rejected.
	var nilCtx context.Context
	_, err = kp.ResolveKey(nilCtx, testKeyID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "context must not be nil")

	// Canceled context rejected and wrapped.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = kp.ResolveKey(canceledCtx, testKeyID)
	require.ErrorIs(t, err, context.Canceled)

	// Valid context succeeds.
	got, err := kp.ResolveKey(context.Background(), testKeyID)
	require.NoError(t, err)
	assert.Equal(t, pub, got)
}

func TestValidator_ValidateTokenPropagatesContext(t *testing.T) {
	pub, priv := generateEd25519(t)
	tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, baseMapClaims(testNow()))

	type ctxKey struct{}
	kp := &contextCapturingKeyProvider{pub: pub}
	v, err := NewValidator(ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}, WithValidatorClock(testNow))
	require.NoError(t, err)

	// Nil context rejected before key resolution.
	var nilCtx context.Context
	_, err = v.ValidateToken(nilCtx, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "context must not be nil")
	assert.Nil(t, kp.gotCtx)

	// Context value reaches KeyProvider.ResolveKey.
	ctx := context.WithValue(context.Background(), ctxKey{}, "req-123")
	claims, err := v.ValidateToken(ctx, tok)
	require.NoError(t, err)
	require.NotNil(t, claims)
	require.NotNil(t, kp.gotCtx)
	assert.Equal(t, "req-123", kp.gotCtx.Value(ctxKey{}))

	// Wrapped context.Canceled / context.DeadlineExceeded are preserved via errors.Is.
	kp.err = context.Canceled
	_, err = v.ValidateToken(context.Background(), tok)
	require.ErrorIs(t, err, context.Canceled)

	kp.err = context.DeadlineExceeded
	_, err = v.ValidateToken(context.Background(), tok)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestValidateToken_SecurityAuditRegressions(t *testing.T) {
	now := testNow()
	pub, priv := generateEd25519(t)
	v := newTestValidator(t, pub)

	signRaw := func(headerJSON, payloadJSON string) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
		p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
		signingInput := h + "." + p
		sig := ed25519.Sign(priv, []byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	validHeader := `{"alg":"EdDSA","typ":"at+jwt","kid":"key-1"}`
	validPayload := `{"iss":"https://auth.example.com","aud":"example-api","sub":"user-1","iat":1797991200,"nbf":1797991200,"exp":1797992100,"jti":"jwt_1"}`

	t.Run("duplicate JSON key in header rejected", func(t *testing.T) {
		dupHeader := `{"alg":"EdDSA","typ":"JWT","typ":"at+jwt","kid":"key-1"}`
		_, err := v.ValidateToken(context.Background(), signRaw(dupHeader, validPayload))
		require.ErrorIs(t, err, ErrInvalidHeader)
	})

	t.Run("duplicate JSON key in payload rejected", func(t *testing.T) {
		dupPayload := `{"iss":"https://auth.example.com","aud":"example-api","sub":"user-1","sub":"admin","iat":1797991200,"nbf":1797991200,"exp":1797992100,"jti":"jwt_1"}`
		_, err := v.ValidateToken(context.Background(), signRaw(validHeader, dupPayload))
		require.ErrorIs(t, err, ErrMissingClaim)
	})

	t.Run("CRLF injected into signature segment rejected", func(t *testing.T) {
		validTok := signRaw(validHeader, validPayload)
		parts := strings.Split(validTok, ".")
		smuggled := parts[0] + "." + parts[1] + "." + parts[2][:10] + "\r\n" + parts[2][10:]
		_, err := v.ValidateToken(context.Background(), smuggled)
		require.ErrorIs(t, err, ErrInvalidHeader)
	})

	t.Run("non-canonical trailing base64url bits in signature rejected", func(t *testing.T) {
		validTok := signRaw(validHeader, validPayload)
		parts := strings.Split(validTok, ".")
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		sig := parts[2]
		lastIdx := strings.IndexByte(alphabet, sig[len(sig)-1])
		require.GreaterOrEqual(t, lastIdx, 0)
		mutatedLast := alphabet[lastIdx^1]
		mutatedTok := parts[0] + "." + parts[1] + "." + sig[:len(sig)-1] + string(mutatedLast)
		_, err := v.ValidateToken(context.Background(), mutatedTok)
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("unknown JOSE header rejected by strict allowlist", func(t *testing.T) {
		tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, map[string]any{"cty": "JWT"}, baseMapClaims(now))
		_, err := v.ValidateToken(context.Background(), tok)
		require.ErrorIs(t, err, ErrInvalidHeader)
	})

	t.Run("embedded control characters in kid and claims rejected", func(t *testing.T) {
		require.Error(t, ValidateKeyID("key\x00id"))
		require.Error(t, ValidateKeyID("key\nid"))

		c := baseMapClaims(now)
		c["sub"] = "user\n123"
		tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
		_, err := v.ValidateToken(context.Background(), tok)
		require.ErrorIs(t, err, ErrMissingClaim)

		c2 := baseMapClaims(now)
		c2["org_id"] = "org\x001"
		tok2 := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c2)
		_, err = v.ValidateToken(context.Background(), tok2)
		require.ErrorIs(t, err, ErrInvalidCustomClaim)
	})

	t.Run("iat greater than or equal to exp rejected", func(t *testing.T) {
		c := baseMapClaims(now)
		c["nbf"] = now.Add(-10 * time.Minute).Unix()
		c["exp"] = now.Unix()
		c["iat"] = now.Unix()
		tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)
		_, err := v.ValidateToken(context.Background(), tok)
		require.ErrorIs(t, err, ErrMissingClaim)
	})

	t.Run("WithZeroLeeway enforces strict expiration boundary", func(t *testing.T) {
		kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
		require.NoError(t, err)
		strictV, err := NewValidator(ValidatorConfig{
			Issuer:      testIssuer,
			Audience:    testAudience,
			KeyProvider: kp,
		}, WithValidatorClock(testNow), WithZeroLeeway())
		require.NoError(t, err)

		c := baseMapClaims(now)
		c["iat"] = now.Add(-5 * time.Minute).Unix()
		c["nbf"] = now.Add(-5 * time.Minute).Unix()
		c["exp"] = now.Add(-1 * time.Second).Unix()
		tok := signToken(t, jwt.SigningMethodEdDSA, priv, testKeyID, DefaultHeaderType, nil, c)

		_, err = v.ValidateToken(context.Background(), tok)
		require.NoError(t, err)

		_, err = strictV.ValidateToken(context.Background(), tok)
		require.ErrorIs(t, err, ErrTokenExpired)
	})

	t.Run("nil receiver guards do not panic", func(t *testing.T) {
		var nilVal *Validator
		_, err := nilVal.ValidateToken(context.Background(), "a.b.c")
		require.Error(t, err)
		_, err = nilVal.ValidateAuthorizationHeader(context.Background(), "Bearer a.b.c")
		require.Error(t, err)
		_, err = nilVal.ValidateRequest(httptest.NewRequest(http.MethodGet, "/", nil))
		require.Error(t, err)

		var nilMW *Middleware
		rec := httptest.NewRecorder()
		nilMW.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil), nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)

		nilMW.ServeHTTP(nil, httptest.NewRequest(http.MethodGet, "/", nil), nil)

		mw, err := NewMiddleware(MiddlewareConfig{Validator: v})
		require.NoError(t, err)
		rec2 := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+signRaw(validHeader, validPayload))
		mw.Wrap(nil).ServeHTTP(rec2, req)
		assert.Equal(t, http.StatusOK, rec2.Code)
	})

	t.Run("RSA ValidatePublicKey enforces upper bound, sign, oddness, and exponent max", func(t *testing.T) {
		hugeN := new(big.Int).Lsh(big.NewInt(1), MaxRSAKeyBits)
		hugeN.SetBit(hugeN, 0, 1)
		require.Error(t, ValidatePublicKey(&rsa.PublicKey{N: hugeN, E: 65537}))

		negN := new(big.Int).Neg(new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), 2048), 0, 1))
		require.Error(t, ValidatePublicKey(&rsa.PublicKey{N: negN, E: 65537}))

		evenN := new(big.Int).Lsh(big.NewInt(1), 2048)
		require.Error(t, ValidatePublicKey(&rsa.PublicKey{N: evenN, E: 65537}))

		validOddN := new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), 2047), 0, 1)
		require.Error(t, ValidatePublicKey(&rsa.PublicKey{N: validOddN, E: MaxRSAExponent + 2}))
	})
}

func FuzzExtractBearerToken(f *testing.F) {
	f.Add("")
	f.Add("Bearer abc.def.ghi")
	f.Add("bearer token")
	f.Add("Basic dXNlcjpwYXNz")
	f.Add("Bearer a b")
	f.Add("Bearer tok\x00")
	f.Fuzz(func(_ *testing.T, header string) {
		_, _ = ExtractBearerToken(header)
	})
}

func FuzzValidateToken(f *testing.F) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	if err != nil {
		f.Fatal(err)
	}
	v, err := NewValidator(ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}, WithValidatorClock(testNow))
	if err != nil {
		f.Fatal(err)
	}

	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = v.ValidateToken(context.Background(), raw)
	})
}
