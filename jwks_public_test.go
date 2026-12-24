package gojwt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func fixedCoord(v *big.Int, size int) string {
	out := make([]byte, size)
	v.FillBytes(out)
	return b64url(out)
}

func writeJWKSFile(t *testing.T, dir string, doc any) string {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	p := filepath.Join(dir, "jwks.json")
	require.NoError(t, os.WriteFile(p, raw, 0o600))
	return p
}

func ed25519JWK(kid, alg string, pub ed25519.PublicKey) map[string]string {
	m := map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"kid": kid,
		"use": "sig",
		"x":   b64url(pub),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func ecJWK(t *testing.T, kid, crv, alg string, pub *ecdsa.PublicKey, coordLen int) map[string]string {
	t.Helper()
	raw, err := pub.Bytes()
	require.NoError(t, err)
	require.Len(t, raw, 1+2*coordLen)
	m := map[string]string{
		"kty": "EC",
		"crv": crv,
		"kid": kid,
		"use": "sig",
		"x":   b64url(raw[1 : 1+coordLen]),
		"y":   b64url(raw[1+coordLen : 1+2*coordLen]),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func rsaJWK(kid, alg string, pub *rsa.PublicKey) map[string]string {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	m := map[string]string{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"n":   b64url(pub.N.Bytes()),
		"e":   b64url(eBytes),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func akpJWK(kid, alg string, pub *mldsa.PublicKey) map[string]string {
	m := map[string]string{
		"kty": "AKP",
		"kid": kid,
		"use": "sig",
		"pub": b64url(pub.Bytes()),
	}
	if alg != "" {
		m["alg"] = alg
	}
	return m
}

func TestNewFileKeyProvider_AllSupportedAlgorithms(t *testing.T) {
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

	jwksPath := writeJWKSFile(t, t.TempDir(), map[string]any{
		"keys": []any{
			ed25519JWK("kid-ed", "EdDSA", edPub),
			ecJWK(t, "kid-p256", "P-256", "ES256", &p256Priv.PublicKey, 32),
			ecJWK(t, "kid-p384", "P-384", "ES384", &p384Priv.PublicKey, 48),
			ecJWK(t, "kid-p521", "P-521", "ES512", &p521Priv.PublicKey, 66),
			rsaJWK("kid-rsa", "RS256", &rsaPriv.PublicKey),
			akpJWK("kid-mldsa44", "ML-DSA-44", mldsa44Priv.PublicKey()),
			akpJWK("kid-mldsa65", "ML-DSA-65", mldsa65Priv.PublicKey()),
			akpJWK("kid-mldsa87", "ML-DSA-87", mldsa87Priv.PublicKey()),
		},
	})

	kp, err := NewFileKeyProvider(jwksPath)
	require.NoError(t, err)

	v, err := NewValidator(ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}, WithValidatorClock(testNow))
	require.NoError(t, err)

	cases := []struct {
		name   string
		kid    string
		method jwt.SigningMethod
		signer any
	}{
		{"EdDSA", "kid-ed", jwt.SigningMethodEdDSA, edPriv},
		{"ES256", "kid-p256", jwt.SigningMethodES256, p256Priv},
		{"ES384", "kid-p384", jwt.SigningMethodES384, p384Priv},
		{"ES512", "kid-p521", jwt.SigningMethodES512, p521Priv},
		{"RS256", "kid-rsa", jwt.SigningMethodRS256, rsaPriv},
		{"ML-DSA-44", "kid-mldsa44", signingMethodMLDSA44, mldsa44Priv},
		{"ML-DSA-65", "kid-mldsa65", signingMethodMLDSA65, mldsa65Priv},
		{"ML-DSA-87", "kid-mldsa87", signingMethodMLDSA87, mldsa87Priv},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := signToken(t, tc.method, tc.signer, tc.kid, DefaultHeaderType, nil, baseMapClaims(testNow()))
			claims, err := v.ValidateToken(context.Background(), tok)
			require.NoError(t, err)
			assert.Equal(t, "user-123", claims.Subject)
		})
	}

	_, err = kp.ResolveKey(context.Background(), "unknown-kid")
	require.ErrorIs(t, err, ErrUnknownKey)
}

func TestFileKeyProvider_ReadsOnceAndIsImmutable(t *testing.T) {
	edPub, _ := generateEd25519(t)
	jwksPath := writeJWKSFile(t, t.TempDir(), map[string]any{
		"keys": []any{ed25519JWK("kid-1", "EdDSA", edPub)},
	})

	kp, err := NewFileKeyProvider(jwksPath)
	require.NoError(t, err)

	// Delete the file after instantiation; cached snapshot must continue to work.
	require.NoError(t, os.Remove(jwksPath))

	got, err := kp.ResolveKey(context.Background(), "kid-1")
	require.NoError(t, err)
	assert.Equal(t, edPub, got)
}

func TestNewFileKeyProvider_ValidationErrors(t *testing.T) {
	edPub, _ := generateEd25519(t)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	t.Run("empty or whitespace path", func(t *testing.T) {
		_, err := NewFileKeyProvider("")
		require.Error(t, err)
		_, err = NewFileKeyProvider("  jwks.json ")
		require.Error(t, err)
	})

	t.Run("nonexistent file", func(t *testing.T) {
		_, err := NewFileKeyProvider(filepath.Join(t.TempDir(), "missing.json"))
		require.Error(t, err)
	})

	t.Run("directory path", func(t *testing.T) {
		_, err := NewFileKeyProvider(t.TempDir())
		require.Error(t, err)
	})

	t.Run("oversized file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "big.json")
		require.NoError(t, os.WriteFile(p, bytes.Repeat([]byte("a"), MaxKeyFileBytes+1), 0o600))
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum size")
	})

	t.Run("invalid json", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "bad.json")
		require.NoError(t, os.WriteFile(p, []byte("{not-json"), 0o600))
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})

	t.Run("duplicate json key", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "dup.json")
		require.NoError(t, os.WriteFile(p, []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","kid":"k2","x":"a"}]}`), 0o600))
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate JSON key")
	})

	t.Run("empty keys array", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{"keys": []any{}})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})

	t.Run("duplicate kid", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{
			"keys": []any{
				ed25519JWK("dup", "EdDSA", edPub),
				ed25519JWK("dup", "EdDSA", edPub),
			},
		})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate kid")
	})

	t.Run("missing kid", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{
			"keys": []any{ed25519JWK("", "EdDSA", edPub)},
		})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})

	t.Run("private key parameter rejected", func(t *testing.T) {
		entry := ed25519JWK("kid-priv", "EdDSA", edPub)
		entry["d"] = "c2VjcmV0"
		p := writeJWKSFile(t, t.TempDir(), map[string]any{"keys": []any{entry}})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "private key")
	})

	t.Run("unsupported use rejected", func(t *testing.T) {
		entry := ed25519JWK("kid-enc", "EdDSA", edPub)
		entry["use"] = "enc"
		p := writeJWKSFile(t, t.TempDir(), map[string]any{"keys": []any{entry}})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "use")
	})

	t.Run("alg mismatch rejected", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{
			"keys": []any{ed25519JWK("kid-bad-alg", "RS256", edPub)},
		})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "alg mismatch")
	})

	t.Run("weak rsa key rejected", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{
			"keys": []any{rsaJWK("kid-weak", "RS256", &weakRSA.PublicKey)},
		})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})

	t.Run("invalid ec point rejected", func(t *testing.T) {
		badEC := ecJWK(t, "kid-bad-ec", "P-256", "ES256", &p256Priv.PublicKey, 32)
		badEC["y"] = fixedCoord(big.NewInt(1), 32)
		p := writeJWKSFile(t, t.TempDir(), map[string]any{"keys": []any{badEC}})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})

	t.Run("unsupported kty rejected", func(t *testing.T) {
		p := writeJWKSFile(t, t.TempDir(), map[string]any{
			"keys": []any{map[string]string{"kty": "oct", "kid": "kid-sym", "k": "abc"}},
		})
		_, err := NewFileKeyProvider(p)
		require.Error(t, err)
	})
}

func TestNewJWKSKeyProviderFromBytes_EmptyAndOversized(t *testing.T) {
	_, err := NewJWKSKeyProviderFromBytes(nil)
	require.Error(t, err)

	_, err = NewJWKSKeyProviderFromBytes(bytes.Repeat([]byte("a"), MaxKeyFileBytes+1))
	require.Error(t, err)
}

func TestNewJWKSKeyProviderFromBytes_SecurityAuditRegressions(t *testing.T) {
	edPub, _ := generateEd25519(t)

	t.Run("key_ops verify accepted", func(t *testing.T) {
		doc, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":     "OKP",
				"crv":     "Ed25519",
				"kid":     "kid-verify",
				"key_ops": []string{"verify"},
				"x":       b64url(edPub),
			}},
		})
		require.NoError(t, err)
		kp, err := NewJWKSKeyProviderFromBytes(doc)
		require.NoError(t, err)
		got, err := kp.ResolveKey(context.Background(), "kid-verify")
		require.NoError(t, err)
		assert.Equal(t, edPub, got)
	})

	t.Run("key_ops encrypt rejected", func(t *testing.T) {
		doc, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":     "OKP",
				"crv":     "Ed25519",
				"kid":     "kid-enc",
				"key_ops": []string{"encrypt"},
				"x":       b64url(edPub),
			}},
		})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(doc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "key_ops")
	})

	t.Run("oth and k parameters rejected in public JWKS", func(t *testing.T) {
		docOth, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "kid-oth",
				"x":   b64url(edPub),
				"oth": []map[string]string{{"r": "abc"}},
			}},
		})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docOth)
		require.Error(t, err)

		docK, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "kid-k",
				"x":   b64url(edPub),
				"k":   "c2VjcmV0",
			}},
		})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docK)
		require.Error(t, err)
	})

	t.Run("oversized RSA public modulus and exponent rejected", func(t *testing.T) {
		hugeN := new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), MaxRSAKeyBits), 0, 1)
		docHugeN, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "RSA",
				"kid": "kid-huge-n",
				"n":   b64url(hugeN.Bytes()),
				"e":   b64url(big.NewInt(65537).Bytes()),
			}},
		})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docHugeN)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum")

		validN := new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), 2047), 0, 1)
		hugeE := new(big.Int).Lsh(big.NewInt(1), 40)
		docHugeE, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "RSA",
				"kid": "kid-huge-e",
				"n":   b64url(validN.Bytes()),
				"e":   b64url(hugeE.Bytes()),
			}},
		})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docHugeE)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "int32")
	})

	t.Run("deeply nested JSON exceeding limit rejected", func(t *testing.T) {
		deep := strings.Repeat("[", maxJSONNestingDepth+1) + strings.Repeat("]", maxJSONNestingDepth+1)
		_, err := NewJWKSKeyProviderFromBytes([]byte(deep))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nesting depth")
	})

	t.Run("AKP validation errors", func(t *testing.T) {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)

		// Missing alg rejected.
		docNoAlg, err := json.Marshal(map[string]any{"keys": []any{akpJWK("kid-noalg", "", sk.PublicKey())}})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docNoAlg)
		require.Error(t, err)

		// Private seed "priv" rejected in public JWKS.
		withPriv := akpJWK("kid-priv", "ML-DSA-44", sk.PublicKey())
		withPriv["priv"] = b64url(sk.Bytes())
		docPriv, err := json.Marshal(map[string]any{"keys": []any{withPriv}})
		require.NoError(t, err)
		_, err = NewJWKSKeyProviderFromBytes(docPriv)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "private key")
	})
}

func TestFileKeyProvider_ContextEnforcement(t *testing.T) {
	edPub, _ := generateEd25519(t)
	jwksPath := writeJWKSFile(t, t.TempDir(), map[string]any{
		"keys": []any{ed25519JWK("kid-1", "EdDSA", edPub)},
	})

	kp, err := NewFileKeyProvider(jwksPath)
	require.NoError(t, err)

	var nilCtx context.Context
	_, err = kp.ResolveKey(nilCtx, "kid-1")
	require.Error(t, err)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = kp.ResolveKey(canceled, "kid-1")
	require.ErrorIs(t, err, context.Canceled)
}

func FuzzNewJWKSKeyProviderFromBytes(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"invalid"}]}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = NewJWKSKeyProviderFromBytes(data)
	})
}
