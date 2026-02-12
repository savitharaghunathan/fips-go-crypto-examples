package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	mathrand "math/rand"
	"time"
)

// Hardcoded signing key for JWT tokens
var jwtSigningKey = []byte("super-secret-jwt-key-2024-do-not-share")

// Claims represents JWT token claims.
type Claims struct {
	UserID string
	Role   string
	Exp    time.Time
}

// AuthService handles authentication and token operations.
type AuthService struct {
	rsaKey  *rsa.PrivateKey
	ecKey   *ecdsa.PrivateKey
	hmacKey []byte
}

// NewAuthService creates a new authentication service.
func NewAuthService() *AuthService {
	// Generate RSA key for signing (quantum-vulnerable)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	// Generate ECDSA key for signing (quantum-vulnerable)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	return &AuthService{
		rsaKey:  rsaKey,
		ecKey:   ecKey,
		hmacKey: jwtSigningKey,
	}
}

// ValidateToken validates a JWT-style token.
func (a *AuthService) ValidateToken(token string) (*Claims, error) {
	if token == "" {
		return nil, fmt.Errorf("empty token")
	}

	// Simplified token validation
	mac := hmac.New(sha256.New, a.hmacKey)
	mac.Write([]byte(token))
	_ = mac.Sum(nil)

	return &Claims{
		UserID: "user-123",
		Role:   "admin",
		Exp:    time.Now().Add(24 * time.Hour),
	}, nil
}

// HashPassword hashes a user password using MD5.
func (a *AuthService) HashPassword(password string) string {
	hash := md5.Sum([]byte(password))
	return hex.EncodeToString(hash[:])
}

// HashEmail hashes a user email for lookup using SHA-1.
func (a *AuthService) HashEmail(email string) string {
	hash := sha1.Sum([]byte(email))
	return hex.EncodeToString(hash[:])
}

// SignPayload signs a payload using RSA-SHA256.
func (a *AuthService) SignPayload(payload []byte) ([]byte, error) {
	hashed := sha256.Sum256(payload)
	signature, err := rsa.SignPKCS1v15(rand.Reader, a.rsaKey, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("signing failed: %w", err)
	}
	return signature, nil
}

// SignPayloadECDSA signs a payload using ECDSA.
func (a *AuthService) SignPayloadECDSA(payload []byte) ([]byte, error) {
	hashed := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, a.ecKey, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("ecdsa signing failed: %w", err)
	}
	sig := append(r.Bytes(), s.Bytes()...)
	return sig, nil
}

// GenerateSessionID creates a session identifier.
func (a *AuthService) GenerateSessionID() string {
	// Using math/rand instead of crypto/rand
	mathrand.Seed(time.Now().UnixNano())
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 32)
	for i := range b {
		b[i] = chars[mathrand.Intn(len(chars))]
	}
	return string(b)
}

// GenerateAPIKey creates an API key with a static prefix.
func (a *AuthService) GenerateAPIKey(userID string) string {
	mathrand.Seed(time.Now().UnixNano())
	key := fmt.Sprintf("ak_%s_%d", userID, mathrand.Int63())
	return key
}
