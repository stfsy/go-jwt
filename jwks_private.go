package gojwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// MaxRSAPrivateKeyBits caps accepted RSA private key modulus sizes to prevent excessive startup CPU usage.
const MaxRSAPrivateKeyBits = MaxRSAKeyBits

// LoadSignerFromJWKSFile reads and validates the single active private signing key
// from an RFC 7517 / RFC 9964 JWKS JSON file on disk. It supports OKP (Ed25519),
// EC (P-256/P-384/P-521), RSA (2048..8192 bits), and AKP (ML-DSA-44/65/87) keys.
// Error messages never include raw private key material.
func LoadSignerFromJWKSFile(path string) (string, crypto.Signer, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return "", nil, fmt.Errorf("key file path must be non-empty and free of leading/trailing whitespace")
	}

	cleaned := filepath.Clean(path)
	f, err := os.Open(cleaned)
	if err != nil {
		return "", nil, fmt.Errorf("open key file %q: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("stat key file %q: %w", cleaned, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("key file path %q must be a regular file", cleaned)
	}
	if info.Size() > MaxKeyFileBytes {
		return "", nil, fmt.Errorf("key file %q exceeds maximum size of %d bytes", cleaned, MaxKeyFileBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxKeyFileBytes+1))
	if err != nil {
		return "", nil, fmt.Errorf("read key file %q: %w", cleaned, err)
	}
	defer clear(data)
	if len(data) > MaxKeyFileBytes {
		return "", nil, fmt.Errorf("key file %q exceeds maximum size of %d bytes", cleaned, MaxKeyFileBytes)
	}

	kid, signer, err := LoadSignerFromJWKSBytes(data)
	if err != nil {
		return "", nil, fmt.Errorf("private JWKS file %q: %w", cleaned, err)
	}
	return kid, signer, nil
}

// LoadSignerFromJWKSBytes parses and validates a single active private signing key
// from an RFC 7517 JWKS JSON payload in memory. It supports OKP (Ed25519),
// EC (P-256/P-384/P-521), and RSA (>= 2048 bits, <= 8192 bits) keys.
// Error messages never include raw private key material.
func LoadSignerFromJWKSBytes(data []byte) (string, crypto.Signer, error) {
	if len(data) == 0 {
		return "", nil, fmt.Errorf("private JWKS payload must not be empty")
	}
	if len(data) > MaxKeyFileBytes {
		return "", nil, fmt.Errorf("private JWKS payload exceeds maximum size of %d bytes", MaxKeyFileBytes)
	}

	if err := rejectDuplicateJSONKeys(data); err != nil {
		return "", nil, fmt.Errorf("parse private JWKS: %w", err)
	}

	var doc jwksDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", nil, fmt.Errorf("parse private JWKS: invalid JSON")
	}
	if len(doc.Keys) == 0 {
		return "", nil, fmt.Errorf("private JWKS contains no keys")
	}
	if len(doc.Keys) != 1 {
		return "", nil, fmt.Errorf("private JWKS must contain exactly 1 active signing key, got %d", len(doc.Keys))
	}

	entry := doc.Keys[0]
	if err := ValidateKeyID(entry.Kid); err != nil {
		return "", nil, fmt.Errorf("private JWKS invalid kid: %w", err)
	}
	if len(entry.Oth) > 0 || entry.K != "" {
		return "", nil, fmt.Errorf("private JWKS entry (kid %q): unsupported JWK parameters oth or k", entry.Kid)
	}
	if entry.Use != "" && entry.Use != "sig" {
		return "", nil, fmt.Errorf("unsupported JWK use %q (expected \"sig\")", entry.Use)
	}
	if err := validatePrivateKeyOps(entry.KeyOps); err != nil {
		return "", nil, fmt.Errorf("private JWKS entry (kid %q): %w", entry.Kid, err)
	}

	signer, err := parsePrivateJWKSigner(entry)
	if err != nil {
		return "", nil, fmt.Errorf("private JWKS entry (kid %q): %w", entry.Kid, err)
	}

	method, err := signingMethodForPublicKey(signer.Public())
	if err != nil {
		return "", nil, fmt.Errorf("private JWKS entry (kid %q): %w", entry.Kid, err)
	}
	if entry.Alg != "" && entry.Alg != method.Alg() {
		return "", nil, fmt.Errorf("private JWKS entry (kid %q): alg %q does not match key algorithm %q", entry.Kid, entry.Alg, method.Alg())
	}

	return entry.Kid, signer, nil
}

func parsePrivateJWKSigner(entry jwkEntry) (crypto.Signer, error) {
	switch entry.Kty {
	case "OKP":
		return parseEd25519PrivateJWK(entry)
	case "EC":
		return parseECPrivateJWK(entry)
	case "RSA":
		return parseRSAPrivateJWK(entry)
	case "AKP":
		return parseAKPPrivateJWK(entry)
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", entry.Kty)
	}
}

func parseEd25519PrivateJWK(entry jwkEntry) (ed25519.PrivateKey, error) {
	if entry.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve %q (expected \"Ed25519\")", entry.Crv)
	}
	if entry.X == "" || entry.D == "" {
		return nil, fmt.Errorf("Ed25519 private JWK requires x and d parameters")
	}

	xBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.X)
	if err != nil {
		return nil, fmt.Errorf("decode OKP coordinate x")
	}
	dBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.D)
	if err != nil {
		return nil, fmt.Errorf("decode OKP private parameter d")
	}
	defer clear(dBytes)
	if len(xBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("Ed25519 coordinate x must be %d bytes", ed25519.PublicKeySize)
	}
	if len(dBytes) != ed25519.SeedSize {
		return nil, fmt.Errorf("Ed25519 private parameter d must be %d bytes", ed25519.SeedSize)
	}

	priv := ed25519.NewKeyFromSeed(dBytes)
	pub := priv.Public().(ed25519.PublicKey)
	if !pub.Equal(ed25519.PublicKey(xBytes)) {
		clear(priv)
		return nil, fmt.Errorf("Ed25519 public key x does not match private key d")
	}
	if err := ValidatePublicKey(pub); err != nil {
		clear(priv)
		return nil, err
	}
	return priv, nil
}

func parseECPrivateJWK(entry jwkEntry) (*ecdsa.PrivateKey, error) {
	if entry.Crv == "" || entry.X == "" || entry.Y == "" || entry.D == "" {
		return nil, fmt.Errorf("EC private JWK requires crv, x, y, and d parameters")
	}

	var curve elliptic.Curve
	var coordLen int
	switch entry.Crv {
	case "P-256":
		curve = elliptic.P256()
		coordLen = 32
	case "P-384":
		curve = elliptic.P384()
		coordLen = 48
	case "P-521":
		curve = elliptic.P521()
		coordLen = 66
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", entry.Crv)
	}

	xBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.X)
	if err != nil {
		return nil, fmt.Errorf("decode EC coordinate x")
	}
	yBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Y)
	if err != nil {
		return nil, fmt.Errorf("decode EC coordinate y")
	}
	dBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.D)
	if err != nil {
		return nil, fmt.Errorf("decode EC private parameter d")
	}
	defer clear(dBytes)
	if len(xBytes) != coordLen || len(yBytes) != coordLen {
		return nil, fmt.Errorf("EC coordinates must be %d bytes for curve %s", coordLen, entry.Crv)
	}
	if len(dBytes) != coordLen {
		return nil, fmt.Errorf("EC private parameter d must be %d bytes for curve %s", coordLen, entry.Crv)
	}

	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+coordLen], xBytes)
	copy(uncompressed[1+coordLen:], yBytes)
	expectedPub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, fmt.Errorf("invalid EC public point for curve %s: %w", entry.Crv, err)
	}

	priv, err := ecdsa.ParseRawPrivateKey(curve, dBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid EC private key for curve %s", entry.Crv)
	}
	if !priv.PublicKey.Equal(expectedPub) {
		return nil, fmt.Errorf("EC public key (x, y) does not match private key d")
	}
	if err := ValidatePublicKey(&priv.PublicKey); err != nil {
		return nil, err
	}
	return priv, nil
}

func parseRSAPrivateJWK(entry jwkEntry) (*rsa.PrivateKey, error) {
	if entry.N == "" || entry.E == "" || entry.D == "" || entry.P == "" || entry.Q == "" || entry.Dp == "" || entry.Dq == "" || entry.Qi == "" {
		return nil, fmt.Errorf("RSA private JWK requires n, e, d, p, q, dp, dq, and qi parameters")
	}

	decodeBoundedInt := func(raw, field string) (*big.Int, error) {
		b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("decode RSA parameter %s", field)
		}
		defer clear(b)
		v := new(big.Int).SetBytes(b)
		if v.BitLen() > MaxRSAPrivateKeyBits {
			return nil, fmt.Errorf("RSA parameter %s exceeds maximum %d bits", field, MaxRSAPrivateKeyBits)
		}
		return v, nil
	}

	n, err := decodeBoundedInt(entry.N, "n")
	if err != nil {
		return nil, err
	}
	eBig, err := decodeBoundedInt(entry.E, "e")
	if err != nil {
		return nil, err
	}
	if !eBig.IsInt64() || eBig.Int64() > MaxRSAExponent {
		return nil, fmt.Errorf("RSA exponent e exceeds supported int32 range")
	}
	d, err := decodeBoundedInt(entry.D, "d")
	if err != nil {
		return nil, err
	}
	p, err := decodeBoundedInt(entry.P, "p")
	if err != nil {
		return nil, err
	}
	q, err := decodeBoundedInt(entry.Q, "q")
	if err != nil {
		return nil, err
	}
	dp, err := decodeBoundedInt(entry.Dp, "dp")
	if err != nil {
		return nil, err
	}
	dq, err := decodeBoundedInt(entry.Dq, "dq")
	if err != nil {
		return nil, err
	}
	qi, err := decodeBoundedInt(entry.Qi, "qi")
	if err != nil {
		return nil, err
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: n,
			E: int(eBig.Int64()),
		},
		D:      d,
		Primes: []*big.Int{p, q},
		Precomputed: rsa.PrecomputedValues{
			Dp:   dp,
			Dq:   dq,
			Qinv: qi,
		},
	}
	if err := ValidatePublicKey(&priv.PublicKey); err != nil {
		return nil, err
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("RSA private key failed validation")
	}
	expected := *priv
	expected.Precomputed = rsa.PrecomputedValues{}
	expected.Precompute()
	if expected.Precomputed.Dp.Cmp(dp) != 0 ||
		expected.Precomputed.Dq.Cmp(dq) != 0 ||
		expected.Precomputed.Qinv.Cmp(qi) != 0 {
		return nil, fmt.Errorf("RSA CRT precomputed parameters do not match private key")
	}
	priv.Precomputed = expected.Precomputed
	return priv, nil
}

func parseAKPPrivateJWK(entry jwkEntry) (*mldsa.PrivateKey, error) {
	params, ok := mldsaParamsForAlg(entry.Alg)
	if !ok {
		return nil, fmt.Errorf("AKP private JWK requires supported alg (ML-DSA-44, ML-DSA-65, or ML-DSA-87), got %q", entry.Alg)
	}
	if entry.Pub == "" || entry.Priv == "" {
		return nil, fmt.Errorf("AKP private JWK requires pub and priv parameters")
	}

	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Pub)
	if err != nil {
		return nil, fmt.Errorf("decode AKP pub parameter")
	}
	privBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Priv)
	if err != nil {
		return nil, fmt.Errorf("decode AKP priv parameter")
	}
	defer clear(privBytes)

	if len(privBytes) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("AKP priv seed must be %d bytes", mldsa.PrivateKeySize)
	}

	expectedPub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key", entry.Alg)
	}
	priv, err := mldsa.NewPrivateKey(params, privBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s private key", entry.Alg)
	}
	if !priv.PublicKey().Equal(expectedPub) {
		return nil, fmt.Errorf("%s public key pub does not match private key priv", entry.Alg)
	}
	if err := ValidatePublicKey(priv.PublicKey()); err != nil {
		return nil, err
	}
	return priv, nil
}

func validatePrivateKeyOps(ops []string) error {
	if len(ops) == 0 {
		return nil
	}
	hasSign := false
	for _, op := range ops {
		switch op {
		case "sign":
			hasSign = true
		case "verify":
			// Allowed alongside "sign".
		default:
			return fmt.Errorf("unsupported JWK key_ops entry %q for signing key", op)
		}
	}
	if !hasSign {
		return fmt.Errorf("signing JWK key_ops must include \"sign\"")
	}
	return nil
}
