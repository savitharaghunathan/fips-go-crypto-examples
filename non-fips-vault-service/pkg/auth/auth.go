// Package auth provides an intentionally non-FIPS-compliant authentication
// service for the demo vault application. It uses a variety of JWT signing
// algorithms, password hashing schemes, and an insecure PRNG to showcase
// patterns that would need to be migrated for FIPS 140-3 compliance.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	mathrand "math/rand" // rule fips-go-ops-00200: insecure PRNG
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"  // rule fips-go-crypto-00700: argon2 password hashing
	"golang.org/x/crypto/bcrypt"  // rule fips-go-crypto-00701: bcrypt password hashing
	"golang.org/x/crypto/ed25519" // x/crypto ed25519 (frozen wrapper around crypto/ed25519)
	"golang.org/x/oauth2"         // rule fips-go-pqc-jwt-00300: OAuth2
)

// contextKey is an unexported type used for context value keys to avoid collisions.
type contextKey string

const userContextKey contextKey = "user"

// User represents an authenticated user stored in the in-memory user store.
type User struct {
	ID           string
	Email        string
	PasswordHash string
}

// Claims extends jwt.RegisteredClaims with application-specific fields.
type Claims struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"`
	jwt.RegisteredClaims
}

// AuthService provides authentication, JWT token creation/validation, password
// hashing, session management, and OAuth2 configuration. It stores users in an
// in-memory map and generates cryptographic key pairs at construction time.
type AuthService struct {
	users      map[string]*User // keyed by email
	rsaPrivKey *rsa.PrivateKey
	rsaPubKey  *rsa.PublicKey
	ecPrivKey  *ecdsa.PrivateKey
	ecPubKey   *ecdsa.PublicKey
	edPrivKey  ed25519.PrivateKey
	edPubKey   ed25519.PublicKey
	hmacSecret []byte // hardcoded HMAC key for HS256 (intentionally insecure for demo)
}

// NewAuthService creates a new AuthService with freshly generated RSA, ECDSA (P-256),
// and Ed25519 key pairs and a hardcoded HMAC secret.
func NewAuthService() *AuthService {
	// Generate RSA 2048-bit key pair
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA key: %v", err))
	}

	// Generate ECDSA P-256 key pair
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate ECDSA key: %v", err))
	}

	// Generate Ed25519 key pair using golang.org/x/crypto/ed25519
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate Ed25519 key: %v", err))
	}

	// Hardcoded HMAC secret — intentionally insecure for demonstration purposes.
	hmacSecret := []byte("super-secret-hmac-key-not-for-production")

	return &AuthService{
		users:      make(map[string]*User),
		rsaPrivKey: rsaKey,
		rsaPubKey:  &rsaKey.PublicKey,
		ecPrivKey:  ecKey,
		ecPubKey:   &ecKey.PublicKey,
		edPrivKey:  edPriv,
		edPubKey:   edPub,
		hmacSecret: hmacSecret,
	}
}

// RegisterUser creates a new user with a bcrypt-hashed password and stores it
// in the in-memory user map. Returns an error if the email is already registered.
func (a *AuthService) RegisterUser(email, password string) (*User, error) {
	if _, exists := a.users[email]; exists {
		return nil, errors.New("user already exists")
	}

	// rule fips-go-crypto-00701: bcrypt password hashing
	hash, err := a.HashPasswordBcrypt(password)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Generate a pseudo-UUID for the user ID
	id := generateUUID()

	user := &User{
		ID:           id,
		Email:        email,
		PasswordHash: hash,
	}
	a.users[email] = user
	return user, nil
}

// Authenticate verifies user credentials and returns an RS256-signed JWT token.
func (a *AuthService) Authenticate(email, password string) (string, error) {
	user, exists := a.users[email]
	if !exists {
		return "", errors.New("user not found")
	}

	// Verify the bcrypt password hash
	err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		return "", errors.New("invalid password")
	}

	// Return an RS256-signed JWT
	return a.CreateTokenRS256(user.ID, "user")
}

// CreateTokenRS256 creates a JWT signed with RS256 (RSA PKCS#1 v1.5 + SHA-256).
// rule fips-go-pqc-jwt-00100: RS256 JWT signing
func (a *AuthService) CreateTokenRS256(userID, role string) (string, error) {
	claims := &Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	// rule fips-go-pqc-jwt-00100: using jwt.SigningMethodRS256
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(a.rsaPrivKey)
}

// CreateTokenPS256 creates a JWT signed with PS256 (RSA-PSS + SHA-256).
// rule fips-go-pqc-jwt-00101: PS256 JWT signing
func (a *AuthService) CreateTokenPS256(userID, role string) (string, error) {
	claims := &Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	// rule fips-go-pqc-jwt-00101: using jwt.SigningMethodPS256
	token := jwt.NewWithClaims(jwt.SigningMethodPS256, claims)
	return token.SignedString(a.rsaPrivKey)
}

// CreateTokenES256 creates a JWT signed with ES256 (ECDSA P-256 + SHA-256).
// rule fips-go-pqc-jwt-00102: ES256 JWT signing
func (a *AuthService) CreateTokenES256(userID, role string) (string, error) {
	claims := &Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	// rule fips-go-pqc-jwt-00102: using jwt.SigningMethodES256
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	return token.SignedString(a.ecPrivKey)
}

// CreateTokenEdDSA creates a JWT signed with EdDSA (Ed25519).
// rule fips-go-pqc-jwt-00103: EdDSA JWT signing
func (a *AuthService) CreateTokenEdDSA(userID, role string) (string, error) {
	claims := &Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	// rule fips-go-pqc-jwt-00103: using jwt.SigningMethodEdDSA
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	return token.SignedString(a.edPrivKey)
}

// CreateTokenHS256 creates a JWT signed with HS256 (HMAC-SHA256) using a
// hardcoded symmetric key.
// rule fips-go-pqc-jwt-00200: HS256 JWT signing
func (a *AuthService) CreateTokenHS256(userID, role string) (string, error) {
	claims := &Claims{
		UserID: userID,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	// rule fips-go-pqc-jwt-00200: using jwt.SigningMethodHS256
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(a.hmacSecret)
}

// ValidateToken parses and validates a JWT token string. It first attempts
// RS256 validation, then falls back to other supported signing methods.
func (a *AuthService) ValidateToken(tokenString string) (*Claims, error) {
	claims := &Claims{}

	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		switch token.Method.Alg() {
		case jwt.SigningMethodRS256.Alg(), jwt.SigningMethodPS256.Alg():
			return a.rsaPubKey, nil
		case jwt.SigningMethodES256.Alg():
			return a.ecPubKey, nil
		case jwt.SigningMethodEdDSA.Alg():
			return a.edPubKey, nil
		case jwt.SigningMethodHS256.Alg():
			return a.hmacSecret, nil
		default:
			return nil, fmt.Errorf("unsupported signing method: %v", token.Header["alg"])
		}
	})
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	if !token.Valid {
		return nil, errors.New("invalid token")
	}

	return claims, nil
}

// AuthMiddleware is an HTTP middleware that extracts a Bearer token from the
// Authorization header, validates it, and stores the resulting Claims in the
// request context under the "user" key.
func (a *AuthService) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			http.Error(w, "invalid authorization header format", http.StatusUnauthorized)
			return
		}

		tokenString := parts[1]
		claims, err := a.ValidateToken(tokenString)
		if err != nil {
			http.Error(w, fmt.Sprintf("unauthorized: %v", err), http.StatusUnauthorized)
			return
		}

		// Store claims in request context
		ctx := context.WithValue(r.Context(), userContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// HashPasswordBcrypt hashes a password using bcrypt with the default cost.
// rule fips-go-crypto-00701: bcrypt password hashing
func (a *AuthService) HashPasswordBcrypt(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("bcrypt hashing failed: %w", err)
	}
	return string(hash), nil
}

// HashPasswordArgon2 hashes a password using Argon2id with fixed parameters.
// rule fips-go-crypto-00700: argon2 password hashing (not FIPS-approved)
func (a *AuthService) HashPasswordArgon2(password string) string {
	// Fixed salt for demonstration — in production this must be random per user.
	salt := []byte("fixed-demo-salt!")

	// Argon2id parameters: time=1, memory=64MB, threads=4, keyLen=32
	// rule fips-go-crypto-00700: using argon2.IDKey directly
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
	return hex.EncodeToString(hash)
}

// GenerateSessionID produces a random hex-encoded session identifier using
// math/rand, which is NOT cryptographically secure. This is intentionally
// insecure for demonstration purposes.
// rule fips-go-ops-00200: using math/rand (insecure PRNG) instead of crypto/rand
func (a *AuthService) GenerateSessionID() string {
	// rule fips-go-ops-00200: math/rand is not suitable for security-sensitive values
	src := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(src.Intn(256))
	}
	return hex.EncodeToString(b)
}

// GetOAuthConfig returns a dummy OAuth2 configuration with placeholder values
// for demonstration purposes.
// rule fips-go-pqc-jwt-00300: OAuth2 configuration
func (a *AuthService) GetOAuthConfig() *oauth2.Config {
	// rule fips-go-pqc-jwt-00300: using golang.org/x/oauth2
	return &oauth2.Config{
		ClientID:     "demo-client-id",
		ClientSecret: "demo-client-secret",
		Endpoint: oauth2.Endpoint{
			AuthURL:  "https://provider.example.com/auth",
			TokenURL: "https://provider.example.com/token",
		},
		RedirectURL: "http://localhost:8080/callback",
		Scopes:      []string{"openid", "profile", "email"},
	}
}

// generateUUID produces a version-4 UUID string using crypto/rand.
func generateUUID() string {
	uuid := make([]byte, 16)
	_, err := rand.Read(uuid)
	if err != nil {
		panic(fmt.Sprintf("failed to generate UUID: %v", err))
	}
	// Set version 4 bits
	uuid[6] = (uuid[6] & 0x0f) | 0x40
	// Set variant bits
	uuid[8] = (uuid[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}
