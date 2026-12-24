package gojwt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// MinRSAKeyBits is the minimum accepted RSA modulus size for signing and verification.
	MinRSAKeyBits = 2048
	// MaxRSAKeyBits is the maximum accepted RSA modulus size for signing and verification.
	MaxRSAKeyBits = 8192
	// MaxRSAExponent is the maximum accepted RSA public exponent.
	MaxRSAExponent = math.MaxInt32
	// MaxKeyIDBytes is the maximum accepted byte length for JOSE header "kid".
	MaxKeyIDBytes = 256
	// maxJSONNestingDepth caps JSON container nesting depth in JWT and JWKS payloads.
	maxJSONNestingDepth = 12
)

// KeyProvider resolves a public verification key for a given JOSE header "kid".
type KeyProvider interface {
	ResolveKey(ctx context.Context, kid string) (crypto.PublicKey, error)
}

// StaticKeyProvider resolves verification keys from an immutable in-memory map.
type StaticKeyProvider struct {
	keys map[string]crypto.PublicKey
}

// NewStaticKeyProvider constructs a StaticKeyProvider from a defensive copy of keys.
// It fails fast if keys is empty, any kid is invalid, or any key fails ValidatePublicKey.
func NewStaticKeyProvider(keys map[string]crypto.PublicKey) (*StaticKeyProvider, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("at least one public key is required")
	}

	copied := make(map[string]crypto.PublicKey, len(keys))
	for kid, pub := range keys {
		if err := ValidateKeyID(kid); err != nil {
			return nil, fmt.Errorf("invalid key id: %w", err)
		}
		if err := ValidatePublicKey(pub); err != nil {
			return nil, fmt.Errorf("invalid public key for kid %q: %w", kid, err)
		}
		copied[kid] = pub
	}

	return &StaticKeyProvider{keys: copied}, nil
}

// ResolveKey returns the public key registered for kid, or ErrUnknownKey.
func (p *StaticKeyProvider) ResolveKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if p == nil {
		return nil, fmt.Errorf("static key provider is not initialized")
	}
	if ctx == nil {
		return nil, fmt.Errorf("context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve key %q: %w", kid, err)
	}
	pub, ok := p.keys[kid]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, kid)
	}
	return pub, nil
}

// ValidateKeyID verifies that a JOSE "kid" is non-empty, free of leading/trailing whitespace,
// free of control characters, and within MaxKeyIDBytes.
func ValidateKeyID(kid string) error {
	if kid == "" || strings.TrimSpace(kid) != kid || containsControlChar(kid) {
		return fmt.Errorf("kid must be non-empty, free of leading/trailing whitespace, and free of control characters")
	}
	if len(kid) > MaxKeyIDBytes {
		return fmt.Errorf("kid exceeds maximum length of %d bytes", MaxKeyIDBytes)
	}
	return nil
}

// ValidatePublicKey verifies that pub is a supported, non-nil asymmetric verification key
// meeting minimum cryptographic strength requirements (RSA 2048..8192 bits with odd E in
// [65537, MaxRSAExponent], ECDSA P-256/P-384/P-521, Ed25519, or ML-DSA-44/65/87).
func ValidatePublicKey(pub crypto.PublicKey) error {
	if pub == nil {
		return fmt.Errorf("public key must not be nil")
	}

	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.Sign() <= 0 {
			return fmt.Errorf("RSA public key modulus must be positive")
		}
		if k.N.Bit(0) == 0 {
			return fmt.Errorf("RSA public key modulus must be odd")
		}
		bits := k.N.BitLen()
		if bits < MinRSAKeyBits {
			return fmt.Errorf("RSA key size %d bits is below minimum %d bits", bits, MinRSAKeyBits)
		}
		if bits > MaxRSAKeyBits {
			return fmt.Errorf("RSA key size %d bits exceeds maximum %d bits", bits, MaxRSAKeyBits)
		}
		if k.E < 65537 || k.E > MaxRSAExponent || k.E%2 == 0 {
			return fmt.Errorf("RSA public exponent %d is invalid", k.E)
		}
		return nil

	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return fmt.Errorf("ECDSA public key must not be nil")
		}
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			if _, err := k.Bytes(); err != nil {
				return fmt.Errorf("ECDSA public key is invalid: %w", err)
			}
			return nil
		default:
			return fmt.Errorf("unsupported ECDSA curve %s", curveName(k.Curve))
		}

	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid Ed25519 public key length %d", len(k))
		}
		return nil

	case *mldsa.PublicKey:
		if k == nil {
			return fmt.Errorf("ML-DSA public key must not be nil")
		}
		switch k.Parameters() {
		case mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87():
			if len(k.Bytes()) != k.Parameters().PublicKeySize() {
				return fmt.Errorf("invalid ML-DSA public key encoding length %d", len(k.Bytes()))
			}
			return nil
		default:
			return fmt.Errorf("unsupported ML-DSA parameter set")
		}

	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

func validateAlgMatchesKey(alg string, pub crypto.PublicKey) error {
	switch alg {
	case "RS256":
		if _, ok := pub.(*rsa.PublicKey); !ok {
			return fmt.Errorf("%w: algorithm %s requires *rsa.PublicKey", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ES256":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return fmt.Errorf("%w: algorithm %s requires ECDSA P-256 key", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ES384":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P384() {
			return fmt.Errorf("%w: algorithm %s requires ECDSA P-384 key", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ES512":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P521() {
			return fmt.Errorf("%w: algorithm %s requires ECDSA P-521 key", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "EdDSA":
		if _, ok := pub.(ed25519.PublicKey); !ok {
			return fmt.Errorf("%w: algorithm %s requires ed25519.PublicKey", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ML-DSA-44":
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok || pk == nil || pk.Parameters() != mldsa.MLDSA44() {
			return fmt.Errorf("%w: algorithm %s requires ML-DSA-44 public key", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ML-DSA-65":
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok || pk == nil || pk.Parameters() != mldsa.MLDSA65() {
			return fmt.Errorf("%w: algorithm %s requires ML-DSA-65 public key", ErrInvalidAlgorithm, alg)
		}
		return nil
	case "ML-DSA-87":
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok || pk == nil || pk.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("%w: algorithm %s requires ML-DSA-87 public key", ErrInvalidAlgorithm, alg)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidAlgorithm, alg)
	}
}

func signingMethodForPublicKey(pub crypto.PublicKey) (jwt.SigningMethod, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return jwt.SigningMethodRS256, nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return jwt.SigningMethodES256, nil
		case elliptic.P384():
			return jwt.SigningMethodES384, nil
		case elliptic.P521():
			return jwt.SigningMethodES512, nil
		default:
			return nil, fmt.Errorf("unsupported ECDSA curve %s", curveName(k.Curve))
		}
	case ed25519.PublicKey:
		return jwt.SigningMethodEdDSA, nil
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return signingMethodMLDSA44, nil
		case mldsa.MLDSA65():
			return signingMethodMLDSA65, nil
		case mldsa.MLDSA87():
			return signingMethodMLDSA87, nil
		default:
			return nil, fmt.Errorf("unsupported ML-DSA parameter set")
		}
	default:
		return nil, fmt.Errorf("unsupported signer public key type %T", pub)
	}
}

func curveName(c elliptic.Curve) string {
	if c == nil || c.Params() == nil || c.Params().Name == "" {
		return "<unknown>"
	}
	return c.Params().Name
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON")
	}
	if err := checkJSONValueDuplicateKeys(dec, tok, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("invalid JSON: unexpected trailing data")
	}
	return nil
}

func checkJSONValueDuplicateKeys(dec *json.Decoder, open json.Token, depth int) error {
	delim, ok := open.(json.Delim)
	if !ok {
		return nil
	}
	depth++
	if depth > maxJSONNestingDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum of %d", maxJSONNestingDepth)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON")
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("invalid JSON")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			valTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON")
			}
			if err := checkJSONValueDuplicateKeys(dec, valTok, depth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("invalid JSON")
		}
	case '[':
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON")
			}
			if err := checkJSONValueDuplicateKeys(dec, valTok, depth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("invalid JSON")
		}
	}
	return nil
}
