package gojwt

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// signingMethodMLDSA implements jwt.SigningMethod for NIST FIPS 204 ML-DSA
// algorithms standardized for JOSE/JWT in RFC 9964.
type signingMethodMLDSA struct {
	name   string
	params mldsa.Parameters
}

var (
	signingMethodMLDSA44 = &signingMethodMLDSA{name: "ML-DSA-44", params: mldsa.MLDSA44()}
	signingMethodMLDSA65 = &signingMethodMLDSA{name: "ML-DSA-65", params: mldsa.MLDSA65()}
	signingMethodMLDSA87 = &signingMethodMLDSA{name: "ML-DSA-87", params: mldsa.MLDSA87()}
)

func init() {
	jwt.RegisterSigningMethod(signingMethodMLDSA44.Alg(), func() jwt.SigningMethod { return signingMethodMLDSA44 })
	jwt.RegisterSigningMethod(signingMethodMLDSA65.Alg(), func() jwt.SigningMethod { return signingMethodMLDSA65 })
	jwt.RegisterSigningMethod(signingMethodMLDSA87.Alg(), func() jwt.SigningMethod { return signingMethodMLDSA87 })
}

func (m *signingMethodMLDSA) Alg() string {
	return m.name
}

func (m *signingMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || pk == nil || pk.Parameters() != m.params {
		return jwt.ErrInvalidKeyType
	}
	if len(sig) != m.params.SignatureSize() {
		return jwt.ErrSignatureInvalid
	}
	if err := mldsa.Verify(pk, []byte(signingString), sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func (m *signingMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok || signer == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	pk, ok := signer.Public().(*mldsa.PublicKey)
	if !ok || pk == nil || pk.Parameters() != m.params {
		return nil, jwt.ErrInvalidKeyType
	}
	sig, err := signer.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sign %s: %w", m.name, err)
	}
	return sig, nil
}

func mldsaParamsForAlg(alg string) (mldsa.Parameters, bool) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}
