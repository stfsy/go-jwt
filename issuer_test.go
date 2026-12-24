package gojwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	eventid "github.com/oneweave/event-id"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRoundTrip(t *testing.T, signer crypto.Signer, opts ...func(*IssuerConfig)) (*Issuer, *Validator) {
	t.Helper()
	cfg := IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    testKeyID,
		Signer:   signer,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	issuer, err := NewIssuer(cfg, WithIssuerClock(testNow))
	require.NoError(t, err)

	kp, err := NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: signer.Public()})
	require.NoError(t, err)
	validator, err := NewValidator(ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		HeaderType:  cfg.HeaderType,
		KeyProvider: kp,
	}, WithValidatorClock(testNow))
	require.NoError(t, err)

	return issuer, validator
}

func TestRoundTrip_AllSupportedKeyTypes(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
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
		name    string
		signer  crypto.Signer
		wantAlg string
	}{
		{"EdDSA", edPriv, "EdDSA"},
		{"ES256", p256Priv, "ES256"},
		{"ES384", p384Priv, "ES384"},
		{"ES512", p521Priv, "ES512"},
		{"RS256", rsaPriv, "RS256"},
		{"ML-DSA-44", mldsa44Priv, "ML-DSA-44"},
		{"ML-DSA-65", mldsa65Priv, "ML-DSA-65"},
		{"ML-DSA-87", mldsa87Priv, "ML-DSA-87"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer, validator := newRoundTrip(t, tc.signer)
			assert.Equal(t, tc.wantAlg, issuer.Algorithm())
			assert.Equal(t, testKeyID, issuer.KeyID())

			issued, err := issuer.Issue(IssueRequest{
				Subject: "user-abc",
				Custom: map[string]any{
					"org_id": "org-001",
					"roles":  []string{"admin"},
				},
			})
			require.NoError(t, err)

			// Verify JOSE header fields directly.
			unverified, _, err := jwt.NewParser().ParseUnverified(issued.Token, jwt.MapClaims{})
			require.NoError(t, err)
			assert.Equal(t, DefaultHeaderType, unverified.Header["typ"])
			assert.Equal(t, tc.wantAlg, unverified.Header["alg"])
			assert.Equal(t, testKeyID, unverified.Header["kid"])

			// Verify default jti is a valid event-id with default "jwt" prefix.
			_, err = eventid.Decode(issued.Claims.ID, DefaultTokenIDPrefix)
			require.NoError(t, err)

			// Verify validation succeeds and standard + custom claims match.
			verified, err := validator.ValidateToken(context.Background(), issued.Token)
			require.NoError(t, err)
			assert.Equal(t, issued.Claims.Issuer, verified.Issuer)
			assert.Equal(t, issued.Claims.Audience, verified.Audience)
			assert.Equal(t, issued.Claims.Subject, verified.Subject)
			assert.Equal(t, issued.Claims.ID, verified.ID)
			assert.Equal(t, time.UTC, verified.IssuedAt.Location())
			assert.Equal(t, time.UTC, verified.NotBefore.Location())
			assert.Equal(t, time.UTC, verified.ExpiresAt.Location())
			assert.Equal(t, testNow().Add(DefaultTokenTTL), verified.ExpiresAt)

			orgID, ok := verified.GetString("org_id")
			require.True(t, ok)
			assert.Equal(t, "org-001", orgID)

			roles, ok := verified.GetStringSlice("roles")
			require.True(t, ok)
			assert.Equal(t, []string{"admin"}, roles)
		})
	}
}

func TestIssue_CustomClaimValidationAndTTLs(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	issuer, _ := newRoundTrip(t, edPriv)

	t.Run("reserved claim key rejected", func(t *testing.T) {
		_, err := issuer.Issue(IssueRequest{
			Subject: "user-1",
			Custom:  map[string]any{"iss": "https://evil.example"},
		})
		require.ErrorIs(t, err, ErrInvalidCustomClaim)
	})

	t.Run("control character in custom claim value rejected", func(t *testing.T) {
		_, err := issuer.Issue(IssueRequest{
			Subject: "user-1",
			Custom:  map[string]any{"scope": "read\nwrite"},
		})
		require.ErrorIs(t, err, ErrInvalidCustomClaim)
	})

	t.Run("negative TTL rejected", func(t *testing.T) {
		_, err := issuer.Issue(IssueRequest{
			Subject: "user-1",
			TTL:     -1 * time.Minute,
		})
		require.Error(t, err)
	})

	t.Run("excessive TTL rejected", func(t *testing.T) {
		_, err := issuer.Issue(IssueRequest{
			Subject: "user-1",
			TTL:     DefaultMaxTokenTTL + time.Second,
		})
		require.Error(t, err)
	})
}

func TestNewIssuer_ConfigValidation(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: "", Audience: testAudience, KeyID: testKeyID, Signer: edPriv})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: "", KeyID: testKeyID, Signer: edPriv})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: "", Signer: edPriv})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: nil})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: weakRSA})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: edPriv, HeaderType: " JWT "})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: edPriv, TokenIDPrefix: "toolong"})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: edPriv, TokenIDPrefix: "JWT"})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: edPriv, DefaultTTL: 2 * time.Hour})
	require.Error(t, err)

	_, err = NewIssuer(IssuerConfig{Issuer: testIssuer, Audience: testAudience, KeyID: testKeyID, Signer: edPriv, DefaultTTL: -1 * time.Second})
	require.Error(t, err)
}

func TestIssuedToken_CustomNotBeforeHeaderTypeAndIDGenerator(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	issuer, err := NewIssuer(
		IssuerConfig{
			Issuer:     testIssuer,
			Audience:   testAudience,
			KeyID:      testKeyID,
			Signer:     edPriv,
			HeaderType: "JWT",
		},
		WithIssuerClock(testNow),
		WithIDGenerator(func() (string, error) { return "jwt_customid", nil }),
	)
	require.NoError(t, err)

	nbf := testNow().Add(10 * time.Second)
	issued, err := issuer.Issue(IssueRequest{
		Subject:   "user-1",
		NotBefore: nbf,
		TTL:       5 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, "jwt_customid", issued.Claims.ID)
	assert.Equal(t, nbf, issued.Claims.NotBefore)
	assert.Equal(t, nbf.Add(5*time.Minute), issued.Claims.ExpiresAt)
}

func TestIssuer_NilReceiverAndOversizedToken(t *testing.T) {
	var nilIssuer *Issuer
	_, err := nilIssuer.Issue(IssueRequest{Subject: "user-1"})
	require.Error(t, err)

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	issuer, err := NewIssuer(IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    testKeyID,
		Signer:   edPriv,
	}, WithIssuerClock(testNow))
	require.NoError(t, err)

	_, err = issuer.Issue(IssueRequest{
		Subject: "user-1",
		Custom: map[string]any{
			"blob": strings.Repeat("x", MaxTokenBytes),
		},
	})
	require.ErrorIs(t, err, ErrTokenTooLarge)
}
