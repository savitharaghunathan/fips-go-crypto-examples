# API Surface: Non-FIPS Compliant App (Simplified)

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-18

## Overview

Two packages + `main.go`. No HTTP server, no gRPC — just a `main.go` that calls both packages to exercise all 13 crypto anti-patterns and log results.

## Package: `pkg/auth`

### Purpose
User registration with bcrypt password hashing, JWT RS256 authentication, and quantum-vulnerable signing demonstrations (ECDSA, Ed25519). Triggers 1 FIPS + 4 PQC rules.

### Public API

```go
type AuthService struct { ... }

func NewAuthService() *AuthService
func (a *AuthService) RegisterUser(email, password string) (*User, error)
func (a *AuthService) Authenticate(email, password string) (string, error)  // returns JWT
func (a *AuthService) SignECDSA(data []byte) ([]byte, error)
func (a *AuthService) SignEd25519(data []byte) ([]byte, error)
```

### Rules Triggered (5)

| Rule ID | Import/Pattern | Category |
|---------|---------------|----------|
| fips-go-crypto-00701 | `golang.org/x/crypto/bcrypt` | FIPS |
| fips-go-pqc-00100 | `crypto/rsa` + `rsa.GenerateKey(` | PQC |
| fips-go-pqc-00101 | `crypto/ecdsa` + `ecdsa.Sign(` | PQC |
| fips-go-pqc-00103 | `crypto/ed25519` + `ed25519.Sign(` | PQC |
| fips-go-pqc-jwt-00100 | `SigningMethodRS256` | PQC |

---

## Package: `pkg/crypto`

### Purpose
Cryptographic operations using non-FIPS packages and quantum-vulnerable key exchange. Demonstrates encryption (chacha20poly1305, nacl/box, DES), hashing (blake2b), KDF (argon2), and key exchange (curve25519, ECDH). Triggers 6 FIPS + 1 PQC rules.

### Public API

```go
func EncryptChaCha20Poly1305(key, plaintext []byte) ([]byte, error)
func EncryptNaClBox(plaintext, peerPub, privKey []byte) ([]byte, error)
func HashBlake2b(data []byte) ([]byte, error)
func DeriveKeyArgon2(password, salt []byte) []byte
func KeyExchangeCurve25519(peerPub []byte) ([]byte, []byte, error)
func EncryptDES(key, plaintext []byte) ([]byte, error)
func KeyExchangeECDH() ([]byte, []byte, error)
```

### Rules Triggered (7)

| Rule ID | Import/Pattern | Category |
|---------|---------------|----------|
| fips-go-crypto-00400 | `golang.org/x/crypto/chacha20poly1305` | FIPS |
| fips-go-crypto-00801 | `golang.org/x/crypto/nacl/box` | FIPS |
| fips-go-crypto-00600 | `golang.org/x/crypto/blake2b` | FIPS |
| fips-go-crypto-00700 | `golang.org/x/crypto/argon2` | FIPS |
| fips-go-crypto-00500 | `golang.org/x/crypto/curve25519` | FIPS |
| fips-go-weak-00100 | `crypto/des` | FIPS |
| fips-go-pqc-00102 | `crypto/ecdh` | PQC |

---

## `main.go`

### Purpose
Entry point. Instantiates `AuthService`, calls all crypto functions, logs results. No HTTP/gRPC server.

```go
func main() {
    // Auth demo: register, authenticate (JWT RS256), sign with ECDSA + Ed25519
    authSvc := auth.NewAuthService()
    // ... exercise all auth functions

    // Crypto demo: encrypt, hash, derive, exchange
    // ... exercise all crypto functions

    log.Println("All 13 crypto anti-patterns demonstrated.")
}
```

---

## `go.mod`

```
module github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service

go 1.21

require (
    github.com/golang-jwt/jwt/v5 v5.2.0
    golang.org/x/crypto v0.18.0
)
```

Triggers `fips-go-pqc-version-00100` (Go version lacks PQC support).
