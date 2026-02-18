# Research: Non-FIPS Compliant App with PQC Vulnerabilities

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-18

## R1: Rule Trigger Patterns

Each of the 13 issues requires a specific code pattern to trigger the corresponding Konveyor rule.

### FIPS Issues (7)

| # | Package/Algorithm | Rule ID | Trigger Pattern | FIPS FIX |
|---|-------------------|---------|-----------------|----------|
| 1 | `golang.org/x/crypto/bcrypt` | fips-go-crypto-00701 | `go.referenced` on import | Replace with `crypto/pbkdf2` (Go 1.24+) or `x/crypto/pbkdf2` + SHA-256 |
| 2 | `golang.org/x/crypto/chacha20poly1305` | fips-go-crypto-00400 | `go.referenced` on import | Replace with `crypto/aes` + `crypto/cipher` GCM (AES-256-GCM) |
| 3 | `golang.org/x/crypto/nacl/box` | fips-go-crypto-00801 | `go.referenced` on import | Replace with `crypto/aes` GCM + `crypto/ecdh` P-256 |
| 4 | `golang.org/x/crypto/blake2b` | fips-go-crypto-00600 | `go.referenced` on import | Replace with `crypto/sha256` or `crypto/sha512` |
| 5 | `golang.org/x/crypto/argon2` | fips-go-crypto-00700 | `go.referenced` on import | Replace with `crypto/pbkdf2` (Go 1.24+) or `x/crypto/pbkdf2` + SHA-256 |
| 6 | `golang.org/x/crypto/curve25519` | fips-go-crypto-00500 | `go.referenced` on import | Replace with `crypto/ecdh` using P-256 curve |
| 7 | `crypto/des` | fips-go-weak-00100 | `go.referenced` on import OR `des.NewCipher(` | Replace with `crypto/aes` + `crypto/cipher` GCM |

### PQC Issues (5)

| # | Algorithm | Rule ID | Trigger Pattern | FIPS FIX |
|---|-----------|---------|-----------------|----------|
| 8 | RSA crypto | fips-go-pqc-00100 | `go.referenced` on `crypto/rsa` OR `rsa.GenerateKey(`, `rsa.SignPKCS1v15(` | Migrate to ML-DSA (FIPS 204) for sigs, ML-KEM (FIPS 203) for encryption |
| 9 | ECDSA signing | fips-go-pqc-00101 | `go.referenced` on `crypto/ecdsa` OR `ecdsa.GenerateKey(`, `ecdsa.Sign(` | Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) |
| 10 | Ed25519 signing | fips-go-pqc-00103 | `go.referenced` on `crypto/ed25519` OR `ed25519.GenerateKey(` | Migrate to ML-DSA (FIPS 204) |
| 11 | JWT RSA sigs | fips-go-pqc-jwt-00100 | `SigningMethodRS256` in `*.go` | PQC JWT signing; reduce token lifetimes as interim |
| 12 | ECDH key exchange | fips-go-pqc-00102 | `go.referenced` on `crypto/ecdh` OR `ecdh.P256()` | Migrate to ML-KEM (FIPS 203); hybrid ECDH+ML-KEM |

### go.mod Issue (1)

| # | Rule ID | Trigger Pattern | FIPS FIX |
|---|---------|-----------------|----------|
| 13 | fips-go-pqc-version-00100 | `go.dependency` name=`go`, bounds 1.18–1.23.99 | Upgrade to Go 1.24+ for native FIPS 140-3 + ML-KEM |

## R2: Package Architecture

- **Decision**: 2 packages (`pkg/auth`, `pkg/crypto`) + `main.go`
- **Rationale**: Auth handles identity concerns (bcrypt, JWT, signing keys). Crypto handles data operations (encryption, hashing, KDF, key exchange). Cross-package calls demonstrate real service dependencies without over-engineering.
- **Alternatives rejected**:
  - Single file: doesn't demonstrate inter-package dependency scanning
  - 6 packages (original): over-engineered for 13 issues

### Issue Distribution

| Package | FIPS Issues | PQC Issues | Total |
|---------|------------|------------|-------|
| `pkg/auth` | 1 (bcrypt) | 4 (RSA, ECDSA, Ed25519, JWT RS256) | 5 |
| `pkg/crypto` | 6 (chacha20poly1305, nacl/box, blake2b, argon2, curve25519, DES) | 1 (ECDH) | 7 |
| `go.mod` | 0 | 1 (Go version) | 1 |
| **Total** | **7** | **5 + 1 go.mod** | **13** |

## R3: Dependency Requirements

```
go 1.21

require (
    github.com/golang-jwt/jwt/v5 v5.2.0
    golang.org/x/crypto v0.18.0
)
```

- `golang.org/x/crypto v0.18.0`: bcrypt, chacha20poly1305, nacl/box, blake2b, argon2, curve25519
- `github.com/golang-jwt/jwt/v5`: JWT signing with SigningMethodRS256
- Standard library: crypto/rsa, crypto/ecdsa, crypto/ed25519, crypto/ecdh, crypto/des
- Removed (vs original): grpc, oauth2, k8s client — not needed for simplified scope

## R4: Inline Fix Comment Format

Each violation gets a comment block directly above or beside the offending code:

```go
// FIPS FIX: Replace golang.org/x/crypto/bcrypt with crypto/pbkdf2 (Go 1.24+)
// or golang.org/x/crypto/pbkdf2 with SHA-256 for FIPS-approved password hashing.
hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
```

For PQC issues, include the NIST standard reference:

```go
// FIPS FIX: RSA is vulnerable to quantum computers (Shor's algorithm).
// Migrate to ML-DSA (FIPS 204) for signatures or ML-KEM (FIPS 203) for encryption.
key, err := rsa.GenerateKey(rand.Reader, 2048)
```
