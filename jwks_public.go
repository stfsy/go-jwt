package gojwt

import (
	"context"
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

// MaxKeyFileBytes caps the size of a JWKS file or payload loaded into memory.
const MaxKeyFileBytes = 1 * 1024 * 1024

// FileKeyProvider resolves verification keys loaded once from a JWKS JSON file on disk
// during instantiation. It does not re-read or watch the file after creation.
type FileKeyProvider struct {
	static *StaticKeyProvider
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`

	// Public key parameters.
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Pub string `json:"pub"`

	// Private and symmetric key parameters — rejected in public JWKS.
	D    string          `json:"d"`
	P    string          `json:"p"`
	Q    string          `json:"q"`
	Dp   string          `json:"dp"`
	Dq   string          `json:"dq"`
	Qi   string          `json:"qi"`
	Priv string          `json:"priv"`
	Oth  json.RawMessage `json:"oth"`
	K    string          `json:"k"`
}

// NewFileKeyProvider reads, parses, and validates a standard public JWKS JSON file (RFC 7517)
// from path once at instantiation. It rejects missing/oversized/non-regular files, malformed
// JSON, duplicate JSON keys, duplicate or invalid key IDs, non-signature keys, private key
// material, and weak keys.
func NewFileKeyProvider(path string) (*FileKeyProvider, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return nil, fmt.Errorf("key file path must be non-empty and free of leading/trailing whitespace")
	}

	cleaned := filepath.Clean(path)
	f, err := os.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("open key file %q: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat key file %q: %w", cleaned, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("key file path %q must be a regular file", cleaned)
	}
	if info.Size() > MaxKeyFileBytes {
		return nil, fmt.Errorf("key file %q exceeds maximum size of %d bytes", cleaned, MaxKeyFileBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read key file %q: %w", cleaned, err)
	}
	if len(data) > MaxKeyFileBytes {
		return nil, fmt.Errorf("key file %q exceeds maximum size of %d bytes", cleaned, MaxKeyFileBytes)
	}

	static, err := NewJWKSKeyProviderFromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("load JWKS file %q: %w", cleaned, err)
	}

	return &FileKeyProvider{static: static}, nil
}

// NewJWKSKeyProviderFromBytes parses and validates a standard public JWKS JSON document
// (RFC 7517) from raw bytes and returns an immutable StaticKeyProvider.
func NewJWKSKeyProviderFromBytes(data []byte) (*StaticKeyProvider, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("JWKS payload must not be empty")
	}
	if len(data) > MaxKeyFileBytes {
		return nil, fmt.Errorf("JWKS payload exceeds maximum size of %d bytes", MaxKeyFileBytes)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}

	var doc jwksDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, fmt.Errorf("JWKS contains no keys")
	}

	keys := make(map[string]crypto.PublicKey, len(doc.Keys))
	for i, entry := range doc.Keys {
		if err := ValidateKeyID(entry.Kid); err != nil {
			return nil, fmt.Errorf("JWKS entry %d invalid kid: %w", i, err)
		}
		if _, dup := keys[entry.Kid]; dup {
			return nil, fmt.Errorf("JWKS contains duplicate kid %q", entry.Kid)
		}

		pub, err := parseJWKPublicKey(entry)
		if err != nil {
			return nil, fmt.Errorf("JWKS entry %d (kid %q): %w", i, entry.Kid, err)
		}
		keys[entry.Kid] = pub
	}

	static, err := NewStaticKeyProvider(keys)
	if err != nil {
		return nil, fmt.Errorf("build key provider: %w", err)
	}
	return static, nil
}

// ResolveKey returns the public key registered for kid from the immutable snapshot loaded at startup.
func (p *FileKeyProvider) ResolveKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if p == nil || p.static == nil {
		return nil, fmt.Errorf("file key provider is not initialized")
	}
	return p.static.ResolveKey(ctx, kid)
}

func parseJWKPublicKey(entry jwkEntry) (crypto.PublicKey, error) {
	if entry.D != "" || entry.P != "" || entry.Q != "" || entry.Dp != "" || entry.Dq != "" || entry.Qi != "" || entry.Priv != "" || len(entry.Oth) > 0 || entry.K != "" {
		return nil, fmt.Errorf("private key or symmetric key parameters are not allowed in public JWKS")
	}
	if entry.Use != "" && entry.Use != "sig" {
		return nil, fmt.Errorf("unsupported JWK use %q (expected \"sig\")", entry.Use)
	}
	if err := validatePublicKeyOps(entry.KeyOps); err != nil {
		return nil, err
	}

	var pub crypto.PublicKey
	var err error

	switch entry.Kty {
	case "RSA":
		pub, err = parseRSAPublicJWK(entry)
	case "EC":
		pub, err = parseECPublicJWK(entry)
	case "OKP":
		pub, err = parseOKPPublicJWK(entry)
	case "AKP":
		pub, err = parseAKPPublicJWK(entry)
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", entry.Kty)
	}
	if err != nil {
		return nil, err
	}

	if entry.Alg != "" {
		if err := validateAlgMatchesKey(entry.Alg, pub); err != nil {
			return nil, fmt.Errorf("JWK alg mismatch: %w", err)
		}
	}

	return pub, nil
}

func parseRSAPublicJWK(entry jwkEntry) (*rsa.PublicKey, error) {
	if entry.N == "" || entry.E == "" {
		return nil, fmt.Errorf("RSA JWK requires n and e parameters")
	}

	nBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.N)
	if err != nil {
		return nil, fmt.Errorf("decode RSA modulus n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.E)
	if err != nil {
		return nil, fmt.Errorf("decode RSA exponent e: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() > MaxRSAKeyBits {
		return nil, fmt.Errorf("RSA key size %d bits exceeds maximum %d bits", n.BitLen(), MaxRSAKeyBits)
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Int64() > MaxRSAExponent {
		return nil, fmt.Errorf("RSA exponent e exceeds supported int32 range")
	}
	eInt := int(eBig.Int64())

	pub := &rsa.PublicKey{N: n, E: eInt}
	if err := ValidatePublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func validatePublicKeyOps(ops []string) error {
	if len(ops) == 0 {
		return nil
	}
	hasVerify := false
	for _, op := range ops {
		if op != "verify" {
			return fmt.Errorf("unsupported JWK key_ops entry %q for public verification key", op)
		}
		hasVerify = true
	}
	if !hasVerify {
		return fmt.Errorf("public verification JWK key_ops must include \"verify\"")
	}
	return nil
}

func parseECPublicJWK(entry jwkEntry) (*ecdsa.PublicKey, error) {
	if entry.Crv == "" || entry.X == "" || entry.Y == "" {
		return nil, fmt.Errorf("EC JWK requires crv, x, and y parameters")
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
		return nil, fmt.Errorf("decode EC coordinate x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Y)
	if err != nil {
		return nil, fmt.Errorf("decode EC coordinate y: %w", err)
	}
	if len(xBytes) != coordLen || len(yBytes) != coordLen {
		return nil, fmt.Errorf("EC coordinates must be %d bytes for curve %s", coordLen, entry.Crv)
	}

	// Parse and validate that (x, y) lies on the curve using ecdsa.ParseUncompressedPublicKey.
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+coordLen], xBytes)
	copy(uncompressed[1+coordLen:], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, fmt.Errorf("invalid EC point for curve %s: %w", entry.Crv, err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func parseOKPPublicJWK(entry jwkEntry) (ed25519.PublicKey, error) {
	if entry.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve %q (expected \"Ed25519\")", entry.Crv)
	}
	if entry.X == "" {
		return nil, fmt.Errorf("OKP JWK requires x parameter")
	}

	xBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.X)
	if err != nil {
		return nil, fmt.Errorf("decode OKP coordinate x: %w", err)
	}
	pub := ed25519.PublicKey(xBytes)
	if err := ValidatePublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func parseAKPPublicJWK(entry jwkEntry) (*mldsa.PublicKey, error) {
	params, ok := mldsaParamsForAlg(entry.Alg)
	if !ok {
		return nil, fmt.Errorf("AKP JWK requires supported alg (ML-DSA-44, ML-DSA-65, or ML-DSA-87), got %q", entry.Alg)
	}
	if entry.Pub == "" {
		return nil, fmt.Errorf("AKP JWK requires pub parameter")
	}

	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Pub)
	if err != nil {
		return nil, fmt.Errorf("decode AKP pub parameter: %w", err)
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key: %w", entry.Alg, err)
	}
	if err := ValidatePublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}
