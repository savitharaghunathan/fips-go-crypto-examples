package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

type User struct {
	ID           string
	Email        string
	PasswordHash []byte
}

type Claims struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"`
	jwt.RegisteredClaims
}

type AuthService struct {
	users      map[string]*User
	rsaPrivKey *rsa.PrivateKey
	ecPrivKey  *ecdsa.PrivateKey
	edPrivKey  ed25519.PrivateKey
	edPubKey   ed25519.PublicKey
}

func NewAuthService() *AuthService {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA key: %v", err))
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate ECDSA key: %v", err))
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate Ed25519 key: %v", err))
	}

	return &AuthService{
		users:      make(map[string]*User),
		rsaPrivKey: rsaKey,
		ecPrivKey:  ecKey,
		edPrivKey:  edPriv,
		edPubKey:   edPub,
	}
}

func (a *AuthService) RegisterUser(email, password string) (*User, error) {
	if _, exists := a.users[email]; exists {
		return nil, errors.New("user already exists")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	user := &User{
		ID:           generateUUID(),
		Email:        email,
		PasswordHash: hash,
	}
	a.users[email] = user
	return user, nil
}

func (a *AuthService) Authenticate(email, password string) (string, error) {
	user, exists := a.users[email]
	if !exists {
		return "", errors.New("user not found")
	}

	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)); err != nil {
		return "", errors.New("invalid password")
	}

	claims := &Claims{
		UserID: user.ID,
		Role:   "user",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "non-fips-vault-service",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(a.rsaPrivKey)
}

func (a *AuthService) SignECDSA(data []byte) ([]byte, error) {
	hash := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, a.ecPrivKey, hash[:])
	if err != nil {
		return nil, fmt.Errorf("ECDSA sign failed: %w", err)
	}
	sig := append(r.Bytes(), s.Bytes()...)
	return sig, nil
}

func (a *AuthService) SignEd25519(data []byte) []byte {
	return ed25519.Sign(a.edPrivKey, data)
}

func generateUUID() string {
	uuid := make([]byte, 16)
	_, _ = rand.Read(uuid)
	uuid[6] = (uuid[6] & 0x0f) | 0x40
	uuid[8] = (uuid[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}

var _ = new(big.Int)
