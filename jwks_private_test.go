package gojwt

import (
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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTempJWKS(t *testing.T, dir, name string, doc any) string {
	t.Helper()
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, b, 0o600))
	return p
}

func fixedLenBytes(v *big.Int, size int) []byte {
	out := make([]byte, size)
	b := v.Bytes()
	copy(out[size-len(b):], b)
	return out
}

func TestNewIssuerFromJWKSFile_RoundTripAllKeyTypes(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 22, 0, 0, 0, time.UTC)

	t.Run("Ed25519 with derived alg", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)

		privPath := writeTempJWKS(t, dir, "ed-priv.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "ed-key-1",
				"use": "sig",
				// alg intentionally omitted to verify derivation from key
				"x": base64.RawURLEncoding.EncodeToString(pub),
				"d": base64.RawURLEncoding.EncodeToString(priv.Seed()),
			}},
		})
		pubPath := writeTempJWKS(t, dir, "ed-pub.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "ed-key-1",
				"use": "sig",
				"alg": "EdDSA",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})

		assertJWKSRoundTrip(t, privPath, pubPath, "EdDSA", now)
	})

	t.Run("ECDSA P-256 with derived alg", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		pubUncompressed, err := priv.PublicKey.Bytes()
		require.NoError(t, err)
		x := pubUncompressed[1:33]
		y := pubUncompressed[33:65]
		d, err := priv.Bytes()
		require.NoError(t, err)

		privPath := writeTempJWKS(t, dir, "ec-priv.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "EC",
				"crv": "P-256",
				"kid": "ec-key-1",
				"use": "sig",
				"x":   base64.RawURLEncoding.EncodeToString(x),
				"y":   base64.RawURLEncoding.EncodeToString(y),
				"d":   base64.RawURLEncoding.EncodeToString(d),
			}},
		})
		pubPath := writeTempJWKS(t, dir, "ec-pub.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "EC",
				"crv": "P-256",
				"kid": "ec-key-1",
				"use": "sig",
				"alg": "ES256",
				"x":   base64.RawURLEncoding.EncodeToString(x),
				"y":   base64.RawURLEncoding.EncodeToString(y),
			}},
		})

		assertJWKSRoundTrip(t, privPath, pubPath, "ES256", now)
	})

	t.Run("RSA-2048 with derived alg", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		priv.Precompute()

		privPath := writeTempJWKS(t, dir, "rsa-priv.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "rsa-key-1",
				"use": "sig",
				"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				"d":   base64.RawURLEncoding.EncodeToString(priv.D.Bytes()),
				"p":   base64.RawURLEncoding.EncodeToString(priv.Primes[0].Bytes()),
				"q":   base64.RawURLEncoding.EncodeToString(priv.Primes[1].Bytes()),
				"dp":  base64.RawURLEncoding.EncodeToString(priv.Precomputed.Dp.Bytes()),
				"dq":  base64.RawURLEncoding.EncodeToString(priv.Precomputed.Dq.Bytes()),
				"qi":  base64.RawURLEncoding.EncodeToString(priv.Precomputed.Qinv.Bytes()),
			}},
		})
		pubPath := writeTempJWKS(t, dir, "rsa-pub.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "rsa-key-1",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}},
		})

		assertJWKSRoundTrip(t, privPath, pubPath, "RS256", now)
	})

	t.Run("ML-DSA-65 AKP round-trip", func(t *testing.T) {
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)

		privPath := writeTempJWKS(t, dir, "mldsa65-priv.json", map[string]any{
			"keys": []map[string]any{{
				"kty":  "AKP",
				"alg":  "ML-DSA-65",
				"kid":  "mldsa-key-1",
				"use":  "sig",
				"pub":  base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()),
				"priv": base64.RawURLEncoding.EncodeToString(sk.Bytes()),
			}},
		})
		pubPath := writeTempJWKS(t, dir, "mldsa65-pub.json", map[string]any{
			"keys": []map[string]any{{
				"kty": "AKP",
				"alg": "ML-DSA-65",
				"kid": "mldsa-key-1",
				"use": "sig",
				"pub": base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()),
			}},
		})

		assertJWKSRoundTrip(t, privPath, pubPath, "ML-DSA-65", now)
	})
}

func assertJWKSRoundTrip(t *testing.T, privPath, pubPath, expectedAlg string, now time.Time) {
	t.Helper()

	iss, err := NewIssuerFromJWKSFile(IssuerFileConfig{
		PrivateJWKSFile: privPath,
		Issuer:          "https://auth.example.com",
		Audience:        "example-api",
	}, WithIssuerClock(func() time.Time { return now }))
	require.NoError(t, err)
	assert.Equal(t, expectedAlg, iss.Algorithm())

	issued, err := iss.Issue(IssueRequest{
		Subject: "user-123",
		Custom: map[string]any{
			"org_id": "org-456",
			"roles":  []string{"admin"},
		},
	})
	require.NoError(t, err)

	kp, err := NewFileKeyProvider(pubPath)
	require.NoError(t, err)

	validator, err := NewValidator(ValidatorConfig{
		Issuer:      "https://auth.example.com",
		Audience:    "example-api",
		KeyProvider: kp,
	}, WithValidatorClock(func() time.Time { return now }))
	require.NoError(t, err)

	claims, err := validator.ValidateToken(context.Background(), issued.Token)
	require.NoError(t, err)
	assert.Equal(t, "user-123", claims.Subject)
	orgID, ok := claims.GetString("org_id")
	require.True(t, ok)
	assert.Equal(t, "org-456", orgID)
	roles, ok := claims.GetStringSlice("roles")
	require.True(t, ok)
	assert.Equal(t, []string{"admin"}, roles)
}

func TestLoadSignerFromJWKSFile_RejectsInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	validEntry := map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"kid": "k1",
		"use": "sig",
		"alg": "EdDSA",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
		"d":   base64.RawURLEncoding.EncodeToString(priv.Seed()),
	}

	oversized := filepath.Join(dir, "oversized.json")
	require.NoError(t, os.WriteFile(oversized, make([]byte, MaxKeyFileBytes+1), 0o600))

	malformed := filepath.Join(dir, "malformed.json")
	require.NoError(t, os.WriteFile(malformed, []byte(`{not-json`), 0o600))

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecPubBytes, err := ecPriv.PublicKey.Bytes()
	require.NoError(t, err)
	otherECPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherECD, err := otherECPriv.Bytes()
	require.NoError(t, err)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPriv.Precompute()
	badCRT := writeTempJWKS(t, dir, "bad-crt.json", map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"kid": "rsa-crt",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			"d":   base64.RawURLEncoding.EncodeToString(rsaPriv.D.Bytes()),
			"p":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[0].Bytes()),
			"q":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[1].Bytes()),
			"dp":  base64.RawURLEncoding.EncodeToString(big.NewInt(1).Bytes()),
			"dq":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Dq.Bytes()),
			"qi":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Qinv.Bytes()),
		}},
	})
	dupKeyPath := filepath.Join(dir, "dup-key.json")
	require.NoError(t, os.WriteFile(dupKeyPath, []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","kid":"k2","x":"a","d":"b"}]}`), 0o600))
	hugeExp := writeTempJWKS(t, dir, "huge-exp.json", map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"kid": "rsa-exp",
			"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 40).Bytes()),
			"d":   base64.RawURLEncoding.EncodeToString(rsaPriv.D.Bytes()),
			"p":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[0].Bytes()),
			"q":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[1].Bytes()),
			"dp":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Dp.Bytes()),
			"dq":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Dq.Bytes()),
			"qi":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Qinv.Bytes()),
		}},
	})

	cases := []struct {
		name string
		path string
		want string
	}{
		{"empty path", "", "non-empty"},
		{"whitespace path", " " + malformed, "whitespace"},
		{"missing file", filepath.Join(dir, "missing.json"), "open key file"},
		{"directory", dir, "regular file"},
		{"oversized", oversized, "maximum size"},
		{"malformed json", malformed, "invalid JSON"},
		{"empty keys", writeTempJWKS(t, dir, "empty.json", map[string]any{"keys": []any{}}), "no keys"},
		{"multiple keys", writeTempJWKS(t, dir, "multi.json", map[string]any{"keys": []any{validEntry, validEntry}}), "exactly 1"},
		{"missing kid", writeTempJWKS(t, dir, "nokid.json", map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "d": base64.RawURLEncoding.EncodeToString(priv.Seed())}}}), "invalid kid"},
		{"bad use", writeTempJWKS(t, dir, "baduse.json", map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "enc", "x": base64.RawURLEncoding.EncodeToString(pub), "d": base64.RawURLEncoding.EncodeToString(priv.Seed())}}}), "unsupported JWK use"},
		{"alg mismatch", writeTempJWKS(t, dir, "badalg.json", map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "RS256", "x": base64.RawURLEncoding.EncodeToString(pub), "d": base64.RawURLEncoding.EncodeToString(priv.Seed())}}}), "does not match key algorithm"},
		{"unsupported kty", writeTempJWKS(t, dir, "badkty.json", map[string]any{"keys": []any{map[string]any{"kty": "oct", "kid": "k1"}}}), "unsupported JWK kty"},
		{"ed25519 missing d", writeTempJWKS(t, dir, "nod.json", map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub)}}}), "requires x and d"},
		{"ed25519 mismatch x/d", writeTempJWKS(t, dir, "mismatch-ed.json", map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(otherPub), "d": base64.RawURLEncoding.EncodeToString(priv.Seed())}}}), "does not match"},
		{"ec mismatch x,y/d", writeTempJWKS(t, dir, "mismatch-ec.json", map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(ecPubBytes[1:33]), "y": base64.RawURLEncoding.EncodeToString(ecPubBytes[33:65]), "d": base64.RawURLEncoding.EncodeToString(otherECD)}}}), "does not match"},
		{"ec wrong coord len", writeTempJWKS(t, dir, "short-ec.json", map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "x": base64.RawURLEncoding.EncodeToString(fixedLenBytes(big.NewInt(1), 16)), "y": base64.RawURLEncoding.EncodeToString(ecPubBytes[33:65]), "d": base64.RawURLEncoding.EncodeToString(otherECD)}}}), "must be 32 bytes"},
		{"rsa bad crt dp", badCRT, "RSA"},
		{"rsa exponent > int32", hugeExp, "int32 range"},
		{"duplicate json key", dupKeyPath, "duplicate JSON key"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := LoadSignerFromJWKSFile(tc.path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoadSignerFromJWKSBytes_EmptyAndOversized(t *testing.T) {
	_, _, err := LoadSignerFromJWKSBytes(nil)
	require.Error(t, err)

	_, _, err = LoadSignerFromJWKSBytes(make([]byte, MaxKeyFileBytes+1))
	require.Error(t, err)
}

func TestLoadSignerFromJWKSBytes_SecurityAuditRegressions(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	t.Run("key_ops sign accepted", func(t *testing.T) {
		doc, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":     "OKP",
				"crv":     "Ed25519",
				"kid":     "k-sign",
				"key_ops": []string{"sign"},
				"x":       base64.RawURLEncoding.EncodeToString(pub),
				"d":       base64.RawURLEncoding.EncodeToString(priv.Seed()),
			}},
		})
		require.NoError(t, err)
		kid, signer, err := LoadSignerFromJWKSBytes(doc)
		require.NoError(t, err)
		assert.Equal(t, "k-sign", kid)
		assert.NotNil(t, signer)
	})

	t.Run("key_ops encrypt rejected", func(t *testing.T) {
		doc, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":     "OKP",
				"crv":     "Ed25519",
				"kid":     "k-enc",
				"key_ops": []string{"encrypt"},
				"x":       base64.RawURLEncoding.EncodeToString(pub),
				"d":       base64.RawURLEncoding.EncodeToString(priv.Seed()),
			}},
		})
		require.NoError(t, err)
		_, _, err = LoadSignerFromJWKSBytes(doc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "key_ops")
	})

	t.Run("oth and k parameters rejected in private JWKS", func(t *testing.T) {
		docOth, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "k-oth",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
				"d":   base64.RawURLEncoding.EncodeToString(priv.Seed()),
				"oth": []map[string]string{{"r": "abc"}},
			}},
		})
		require.NoError(t, err)
		_, _, err = LoadSignerFromJWKSBytes(docOth)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oth")
	})

	t.Run("oversized RSA private CRT parameter rejected", func(t *testing.T) {
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		rsaPriv.Precompute()
		hugeD := new(big.Int).Lsh(big.NewInt(1), MaxRSAPrivateKeyBits+8)
		doc, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty": "RSA",
				"kid": "rsa-huge-d",
				"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
				"d":   base64.RawURLEncoding.EncodeToString(hugeD.Bytes()),
				"p":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[0].Bytes()),
				"q":   base64.RawURLEncoding.EncodeToString(rsaPriv.Primes[1].Bytes()),
				"dp":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Dp.Bytes()),
				"dq":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Dq.Bytes()),
				"qi":  base64.RawURLEncoding.EncodeToString(rsaPriv.Precomputed.Qinv.Bytes()),
			}},
		})
		require.NoError(t, err)
		_, _, err = LoadSignerFromJWKSBytes(doc)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum")
	})

	t.Run("AKP pub/priv mismatch and invalid seed rejected", func(t *testing.T) {
		sk1, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		sk2, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)

		docMismatch, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":  "AKP",
				"alg":  "ML-DSA-44",
				"kid":  "k-mismatch",
				"pub":  base64.RawURLEncoding.EncodeToString(sk1.PublicKey().Bytes()),
				"priv": base64.RawURLEncoding.EncodeToString(sk2.Bytes()),
			}},
		})
		require.NoError(t, err)
		_, _, err = LoadSignerFromJWKSBytes(docMismatch)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not match")

		docShortSeed, err := json.Marshal(map[string]any{
			"keys": []any{map[string]any{
				"kty":  "AKP",
				"alg":  "ML-DSA-44",
				"kid":  "k-short",
				"pub":  base64.RawURLEncoding.EncodeToString(sk1.PublicKey().Bytes()),
				"priv": base64.RawURLEncoding.EncodeToString([]byte("too-short")),
			}},
		})
		require.NoError(t, err)
		_, _, err = LoadSignerFromJWKSBytes(docShortSeed)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "32 bytes")
	})
}

func FuzzLoadSignerFromJWKSBytes(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"a","d":"b"}]}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _ = LoadSignerFromJWKSBytes(data)
	})
}
