// Package signing provides document signing operations using various algorithms.
// This is an intentionally non-FIPS-compliant signing service for demonstration purposes.
// It uses quantum-vulnerable algorithms and weak key sizes to illustrate migration targets.
package signing

import (
	"crypto"
	"crypto/dsa"        // fips-go-pqc-00300: DSA is quantum-vulnerable
	"crypto/ecdsa"      // fips-go-pqc-00101: ECDSA signing is quantum-vulnerable
	"crypto/elliptic"   // fips-go-pqc-00104: Elliptic curves are quantum-vulnerable
	cryptorand "crypto/rand"
	"crypto/rsa" // fips-go-pqc-00100: RSA signing is quantum-vulnerable
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/ed25519"   // fips-go-crypto-00501, fips-go-pqc-00103: Ed25519 from x/crypto is quantum-vulnerable
	"golang.org/x/crypto/nacl/sign" // fips-go-crypto-00803: NaCl sign
)

// SignedDocument represents a document that has been signed with a particular algorithm.
type SignedDocument struct {
	DocumentData []byte
	Signature    []byte
	Algorithm    string
}

// SigningService manages cryptographic key pairs and provides document signing capabilities.
type SigningService struct {
	rsaKey     *rsa.PrivateKey
	weakRSAKey *rsa.PrivateKey // fips-go-keysize-00100: intentionally weak 1024-bit RSA key
	ecdsaKey   *ecdsa.PrivateKey
	weakECKey  *ecdsa.PrivateKey // fips-go-keysize-00299: P-224 curve, weak/non-compliant
	ed25519Pub ed25519.PublicKey // fips-go-pqc-00103: Ed25519 from x/crypto — quantum-vulnerable
	ed25519Prv ed25519.PrivateKey
	dsaKey     *dsa.PrivateKey
	naclPub    *[32]byte
	naclPrv    *[64]byte
}

// NewSigningService creates a new SigningService and generates all required key pairs.
func NewSigningService() *SigningService {
	s := &SigningService{}

	// Generate RSA 2048-bit key for normal signing
	// fips-go-pqc-00100: RSA signing is quantum-vulnerable
	rsaKey, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate RSA 2048 key: %v", err))
	}
	s.rsaKey = rsaKey

	// fips-go-keysize-00100: Generate weak RSA 1024-bit key (intentionally weak for demo)
	weakRSA, err := rsa.GenerateKey(cryptorand.Reader, 1024)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate weak RSA 1024 key: %v", err))
	}
	s.weakRSAKey = weakRSA

	// Generate ECDSA key on P-256 for normal signing
	// fips-go-pqc-00101: ECDSA signing is quantum-vulnerable
	// fips-go-pqc-00104: elliptic curves are quantum-vulnerable
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate ECDSA P-256 key: %v", err))
	}
	s.ecdsaKey = ecKey

	// fips-go-keysize-00299: Generate ECDSA key on P-224 (weak/non-compliant curve)
	// fips-go-pqc-00104: elliptic curves are quantum-vulnerable
	weakEC, err := ecdsa.GenerateKey(elliptic.P224(), cryptorand.Reader)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate ECDSA P-224 key: %v", err))
	}
	s.weakECKey = weakEC

	// fips-go-pqc-00103: Ed25519 is quantum-vulnerable
	// fips-go-crypto-00501: using golang.org/x/crypto/ed25519 (NOT stdlib crypto/ed25519)
	edPub, edPrv, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate Ed25519 key: %v", err))
	}
	s.ed25519Pub = edPub
	s.ed25519Prv = edPrv

	// fips-go-pqc-00300: DSA is quantum-vulnerable
	dsaParams := new(dsa.Parameters)
	if err := dsa.GenerateParameters(dsaParams, cryptorand.Reader, dsa.L1024N160); err != nil {
		panic(fmt.Sprintf("signing: failed to generate DSA parameters: %v", err))
	}
	dsaPriv := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: *dsaParams}}
	if err := dsa.GenerateKey(dsaPriv, cryptorand.Reader); err != nil {
		panic(fmt.Sprintf("signing: failed to generate DSA key: %v", err))
	}
	s.dsaKey = dsaPriv

	// fips-go-crypto-00803: NaCl sign
	naclPub, naclPrv, err := sign.GenerateKey(cryptorand.Reader)
	if err != nil {
		panic(fmt.Sprintf("signing: failed to generate NaCl sign key: %v", err))
	}
	s.naclPub = naclPub
	s.naclPrv = naclPrv

	return s
}

// SignDocument dispatches to the appropriate signing method based on the algorithm string.
func (s *SigningService) SignDocument(data []byte, algo string) (*SignedDocument, error) {
	var sig []byte
	var err error

	switch algo {
	case "rsa":
		sig, err = s.SignRSA(data)
	case "rsa-pss":
		sig, err = s.SignRSAPSS(data)
	case "ecdsa":
		sig, err = s.SignECDSA(data)
	case "ed25519":
		sig, err = s.SignEd25519(data)
	case "dsa":
		sig, err = s.SignDSA(data)
	case "nacl":
		sig, err = s.SignNaCl(data)
	default:
		return nil, fmt.Errorf("signing: unsupported algorithm %q", algo)
	}

	if err != nil {
		return nil, fmt.Errorf("signing: %s signing failed: %w", algo, err)
	}

	return &SignedDocument{
		DocumentData: data,
		Signature:    sig,
		Algorithm:    algo,
	}, nil
}

// SignRSA signs the SHA-256 hash of the document using RSA PKCS#1 v1.5.
// fips-go-pqc-00100: RSA signing is quantum-vulnerable
func (s *SigningService) SignRSA(document []byte) ([]byte, error) {
	hash := sha256.Sum256(document)
	signature, err := rsa.SignPKCS1v15(cryptorand.Reader, s.rsaKey, crypto.SHA256, hash[:])
	if err != nil {
		return nil, fmt.Errorf("SignRSA: %w", err)
	}
	return signature, nil
}

// SignRSAPSS signs the SHA-256 hash of the document using RSA-PSS.
// fips-go-pqc-00100: RSA signing is quantum-vulnerable
func (s *SigningService) SignRSAPSS(document []byte) ([]byte, error) {
	hash := sha256.Sum256(document)
	signature, err := rsa.SignPSS(cryptorand.Reader, s.rsaKey, crypto.SHA256, hash[:], nil)
	if err != nil {
		return nil, fmt.Errorf("SignRSAPSS: %w", err)
	}
	return signature, nil
}

// SignECDSA signs the SHA-256 hash of the document using ECDSA with ASN.1 encoding.
// fips-go-pqc-00101: ECDSA signing is quantum-vulnerable
func (s *SigningService) SignECDSA(document []byte) ([]byte, error) {
	hash := sha256.Sum256(document)
	signature, err := ecdsa.SignASN1(cryptorand.Reader, s.ecdsaKey, hash[:])
	if err != nil {
		return nil, fmt.Errorf("SignECDSA: %w", err)
	}
	return signature, nil
}

// SignEd25519 signs the document using Ed25519 from golang.org/x/crypto/ed25519.
// fips-go-pqc-00103: Ed25519 is quantum-vulnerable
// fips-go-crypto-00501: using golang.org/x/crypto/ed25519
func (s *SigningService) SignEd25519(document []byte) ([]byte, error) {
	signature := ed25519.Sign(s.ed25519Prv, document)
	return signature, nil
}

// SignDSA signs the SHA-256 hash of the document using DSA.
// fips-go-pqc-00300: DSA is quantum-vulnerable
func (s *SigningService) SignDSA(document []byte) ([]byte, error) {
	hash := sha256.Sum256(document)
	r, ss, err := dsa.Sign(cryptorand.Reader, s.dsaKey, hash[:])
	if err != nil {
		return nil, fmt.Errorf("SignDSA: %w", err)
	}

	// Combine r and s into a single byte slice: r bytes followed by s bytes
	rBytes := r.Bytes()
	sBytes := ss.Bytes()
	signature := make([]byte, 0, len(rBytes)+len(sBytes)+4)
	// Encode as length-prefixed: [len(r) as 2 bytes][r][len(s) as 2 bytes][s]
	signature = append(signature, byte(len(rBytes)>>8), byte(len(rBytes)))
	signature = append(signature, rBytes...)
	signature = append(signature, byte(len(sBytes)>>8), byte(len(sBytes)))
	signature = append(signature, sBytes...)

	return signature, nil
}

// SignNaCl signs the document using NaCl sign (Ed25519-based).
// fips-go-crypto-00803: NaCl sign is used here
func (s *SigningService) SignNaCl(document []byte) ([]byte, error) {
	// nacl/sign.Sign prepends the signature to the message.
	// The output is signature+message, where signature is the first sign.Overhead bytes.
	signedMessage := sign.Sign(nil, document, s.naclPrv)
	// Extract just the signature portion (first sign.Overhead bytes)
	if len(signedMessage) < sign.Overhead {
		return nil, errors.New("SignNaCl: signed message too short")
	}
	signature := make([]byte, sign.Overhead)
	copy(signature, signedMessage[:sign.Overhead])
	return signature, nil
}

// VerifyRSA verifies an RSA PKCS#1 v1.5 signature against the SHA-256 hash of the document.
// fips-go-pqc-00100: RSA verification is quantum-vulnerable
func (s *SigningService) VerifyRSA(document, signature []byte) bool {
	hash := sha256.Sum256(document)
	err := rsa.VerifyPKCS1v15(&s.rsaKey.PublicKey, crypto.SHA256, hash[:], signature)
	return err == nil
}

// VerifyECDSA verifies an ECDSA ASN.1 signature against the SHA-256 hash of the document.
// fips-go-pqc-00101: ECDSA verification is quantum-vulnerable
func (s *SigningService) VerifyECDSA(document, signature []byte) bool {
	hash := sha256.Sum256(document)
	return ecdsa.VerifyASN1(&s.ecdsaKey.PublicKey, hash[:], signature)
}

// GenerateWeakRSAKey generates a 1024-bit RSA key, which is intentionally weak
// and should not be used in production.
// fips-go-keysize-00100: 1024-bit RSA key is too small for security
func (s *SigningService) GenerateWeakRSAKey() (*rsa.PrivateKey, error) {
	// fips-go-keysize-00100: Weak RSA 1024-bit key generation
	key, err := rsa.GenerateKey(cryptorand.Reader, 1024)
	if err != nil {
		return nil, fmt.Errorf("GenerateWeakRSAKey: %w", err)
	}
	return key, nil
}
