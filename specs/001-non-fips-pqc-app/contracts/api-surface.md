# API Surface: Document Vault Service (Non-FIPS Example)

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-17

## Overview

This document describes both the HTTP/gRPC endpoints and the Go package API surface of the document vault microservice. The service is a runnable microservice with actual implementation logic — services are wired together in `main.go`, call each other through interfaces, and expose a document lifecycle flow via HTTP endpoints.

## HTTP Endpoints

### Public Routes

| Method | Path | Handler | Service Chain | Description |
|--------|------|---------|---------------|-------------|
| POST | `/api/register` | RegisterHandler | auth | Create user, hash password (bcrypt/argon2), generate session |
| POST | `/api/login` | LoginHandler | auth | Validate credentials, issue JWT (RS256/ES256/EdDSA) |
| GET | `/health` | HealthHandler | — | Health check |

### Protected Routes (JWT auth middleware)

| Method | Path | Handler | Service Chain | Description |
|--------|------|---------|---------------|-------------|
| POST | `/api/documents` | UploadHandler | vault → signing | Encrypt document, compute checksum, auto-sign |
| POST | `/api/documents/{id}/sign` | SignHandler | signing | Sign document with RSA/ECDSA/Ed25519/DSA |
| POST | `/api/documents/{id}/share` | ShareHandler | sharing → vault | Key exchange, re-encrypt doc key for peer |
| POST | `/api/documents/{id}/transfer` | TransferHandler | transfer | Send via SSH or encrypt with PGP |

### gRPC Services

```protobuf
service VaultService {
  rpc EncryptDocument(EncryptRequest) returns (EncryptResponse);
  rpc SignDocument(SignRequest) returns (SignResponse);
}
```

gRPC server uses insecure credentials and InsecureSkipVerify — triggers gRPC TLS rules.

## Service Wiring (main.go)

```go
func main() {
    // Initialize services with inter-dependencies
    authSvc    := auth.NewAuthService()
    vaultSvc   := vault.NewVaultService()
    signingSvc := signing.NewSigningService()
    sharingSvc := sharing.NewSharingService(vaultSvc)    // sharing calls vault
    transferSvc := transfer.NewTransferService()

    // Wire into server with auth middleware
    srv := server.NewServer(authSvc, vaultSvc, signingSvc, sharingSvc, transferSvc)

    // Start gRPC server (insecure config)
    go grpc.StartServer(vaultSvc, signingSvc)

    // Run demo lifecycle flow on startup
    runDemoFlow(authSvc, vaultSvc, signingSvc, sharingSvc, transferSvc)

    // Start HTTP server with insecure TLS
    srv.ListenAndServeTLS(certFile, keyFile)
}
```

## Package: `pkg/auth`

### Purpose
JWT-based authentication and user credential management. Provides auth middleware for the server. Triggers pqc-jwt-signatures rules and x/crypto KDF rules.

### Dependencies
- Called by: `server` (middleware + register/login handlers), `main` (wiring)
- Calls: none (leaf service)

### Public API

```go
type AuthService struct { ... }

func NewAuthService() *AuthService
func (a *AuthService) RegisterUser(email, password string) (*User, error)      // bcrypt/argon2 hash
func (a *AuthService) Authenticate(email, password string) (string, error)     // returns JWT
func (a *AuthService) CreateTokenRS256(userID, role string) (string, error)    // RS256 JWT
func (a *AuthService) CreateTokenPS256(userID, role string) (string, error)    // PS256 JWT
func (a *AuthService) CreateTokenES256(userID, role string) (string, error)    // ES256 JWT
func (a *AuthService) CreateTokenEdDSA(userID, role string) (string, error)    // EdDSA JWT
func (a *AuthService) CreateTokenHS256(userID, role string) (string, error)    // HS256 JWT
func (a *AuthService) ValidateToken(tokenString string) (*Claims, error)
func (a *AuthService) AuthMiddleware(next http.Handler) http.Handler           // JWT middleware
func (a *AuthService) HashPasswordBcrypt(password string) (string, error)      // bcrypt
func (a *AuthService) HashPasswordArgon2(password string) string               // argon2
func (a *AuthService) GenerateSessionID() string                               // math/rand
func (a *AuthService) GetOAuthConfig() *oauth2.Config                          // OAuth2
```

### Rules Triggered
- `fips-go-pqc-jwt-00100` (RS256), `fips-go-pqc-jwt-00101` (PS256), `fips-go-pqc-jwt-00102` (ES256), `fips-go-pqc-jwt-00103` (EdDSA), `fips-go-pqc-jwt-00200` (HS256)
- `fips-go-pqc-jwt-00300` (OAuth2)
- `fips-go-crypto-00700` (argon2), `fips-go-crypto-00701` (bcrypt)
- `fips-go-ops-00200` (math/rand)

---

## Package: `pkg/vault`

### Purpose
File encryption and decryption using multiple algorithms. Provides the core document storage layer. Triggers x/crypto cipher rules and weak algorithm rules.

### Dependencies
- Called by: `server` (upload handler), `sharing` (re-encrypt key), `main` (wiring)
- Calls: none directly (signing is called by server after vault returns)

### Public API

```go
type VaultService struct { ... }

func NewVaultService() *VaultService
func (v *VaultService) StoreDocument(name string, data []byte, algo string) (*Document, error)
func (v *VaultService) RetrieveDocument(id string) (*Document, error)
func (v *VaultService) EncryptBlowfish(data []byte) ([]byte, error)
func (v *VaultService) EncryptTwofish(data []byte) ([]byte, error)
func (v *VaultService) EncryptCAST5(data []byte) ([]byte, error)
func (v *VaultService) EncryptChaCha20(data []byte) ([]byte, error)
func (v *VaultService) EncryptSalsa20(data []byte) ([]byte, error)
func (v *VaultService) EncryptChaCha20Poly1305(data []byte) ([]byte, error)
func (v *VaultService) EncryptNaClSecretbox(data []byte) ([]byte, error)
func (v *VaultService) EncryptDES(data []byte) ([]byte, error)
func (v *VaultService) EncryptRC4(data []byte) ([]byte, error)
func (v *VaultService) EncryptAESCBC(data []byte) ([]byte, error)
func (v *VaultService) EncryptAESCFB(data []byte) ([]byte, error)
func (v *VaultService) HashFileMD5(data []byte) string
func (v *VaultService) HashFileSHA1(data []byte) string
func (v *VaultService) DeriveKeyHKDF(secret, salt []byte) []byte
func (v *VaultService) DeriveKeyPBKDF2(password string) []byte
func (v *VaultService) GetDocumentKey(docID string) []byte                     // returns encryption key
```

### Rules Triggered
- `fips-go-crypto-00200` (Blowfish), `fips-go-crypto-00201` (Twofish), `fips-go-crypto-00202` (CAST5)
- `fips-go-crypto-00300` (ChaCha20), `fips-go-crypto-00301` (Salsa20)
- `fips-go-crypto-00400` (ChaCha20-Poly1305), `fips-go-crypto-00802` (NaCl secretbox)
- `fips-go-crypto-00602` (HKDF)
- `fips-go-weak-00100` (DES), `fips-go-weak-00102` (RC4), `fips-go-weak-00200` (MD5), `fips-go-weak-00201` (SHA-1)
- `fips-go-weak-00301` (CBC), `fips-go-weak-00302` (CFB)
- `fips-go-ops-00100` (hardcoded key), `fips-go-ops-00101` (hardcoded IV), `fips-go-ops-00300` (static salt)
- `fips-go-ops-00400` (GCM nonce reuse)
- `fips-go-keysize-00500` (PBKDF2 iterations)

---

## Package: `pkg/signing`

### Purpose
Document digital signatures using multiple quantum-vulnerable schemes. Called after vault encrypts a document.

### Dependencies
- Called by: `server` (sign endpoint, upload auto-sign), `main` (wiring)
- Calls: none (leaf service)

### Public API

```go
type SigningService struct { ... }

func NewSigningService() *SigningService
func (s *SigningService) SignDocument(doc *Document, algo string) (*SignedDocument, error)
func (s *SigningService) SignRSA(document []byte) ([]byte, error)
func (s *SigningService) SignRSAPSS(document []byte) ([]byte, error)
func (s *SigningService) SignECDSA(document []byte) ([]byte, error)
func (s *SigningService) SignEd25519(document []byte) ([]byte, error)          // x/crypto ed25519
func (s *SigningService) SignDSA(document []byte) ([]byte, error)
func (s *SigningService) SignNaCl(document []byte) ([]byte, error)
func (s *SigningService) VerifyRSA(document, signature []byte) bool
func (s *SigningService) VerifyECDSA(document, signature []byte) bool
func (s *SigningService) GenerateWeakRSAKey() (*rsa.PrivateKey, error)         // RSA 1024-bit
```

### Rules Triggered
- `fips-go-pqc-00100` (RSA), `fips-go-pqc-00101` (ECDSA), `fips-go-pqc-00103` (Ed25519), `fips-go-pqc-00300` (DSA)
- `fips-go-pqc-00104` (elliptic curves)
- `fips-go-crypto-00501` (Ed25519 x/crypto), `fips-go-crypto-00803` (NaCl sign)
- `fips-go-keysize-00100` (weak RSA 1024), `fips-go-keysize-00299` (P-224)

---

## Package: `pkg/sharing`

### Purpose
Peer-to-peer document sharing via key exchange. Calls vault to get/re-encrypt document keys for the recipient.

### Dependencies
- Called by: `server` (share endpoint), `main` (wiring)
- Calls: `vault` (GetDocumentKey, re-encrypt for peer)

### Public API

```go
type SharingService struct { ... }

func NewSharingService(vault *vault.VaultService) *SharingService
func (s *SharingService) ShareDocument(docID, recipientID string) (*SharedAccess, error)
func (s *SharingService) ExchangeKeyCurve25519(peerPublic []byte) ([]byte, error)
func (s *SharingService) ExchangeKeyECDH(peerPublic []byte) ([]byte, error)
func (s *SharingService) EncryptForPeer(data, peerPublic []byte) ([]byte, error)  // NaCl box
func (s *SharingService) AuthenticateMessage(data []byte) []byte                   // NaCl auth
func (s *SharingService) ComputeMAC(data []byte) []byte                            // Poly1305
```

### Rules Triggered
- `fips-go-crypto-00500` (Curve25519), `fips-go-crypto-00801` (NaCl box), `fips-go-crypto-00804` (NaCl auth)
- `fips-go-crypto-00401` (Poly1305)
- `fips-go-pqc-00102` (ECDH)

---

## Package: `pkg/transfer`

### Purpose
File transfer via SSH and PGP document import/export. Final step in the document lifecycle.

### Dependencies
- Called by: `server` (transfer endpoint), `main` (wiring)
- Calls: none (leaf service)

### Public API

```go
type TransferService struct { ... }

func NewTransferService() *TransferService
func (t *TransferService) TransferDocument(doc *Document, method, host string) error
func (t *TransferService) ConnectSSH(host string) (*ssh.Client, error)
func (t *TransferService) TransferFile(client *ssh.Client, data []byte) error
func (t *TransferService) EncryptPGP(data []byte) ([]byte, error)
func (t *TransferService) DecryptPGP(data []byte) ([]byte, error)
func (t *TransferService) GenerateSSHKey() ([]byte, error)
```

### Rules Triggered
- `fips-go-crypto-00807` (SSH), `fips-go-crypto-00806` (OpenPGP)
- `fips-go-pqc-jwt-00500` (SSH keys)

---

## Package: `pkg/server`

### Purpose
HTTP/gRPC server with intentionally insecure TLS configurations. Wires all services together via route handlers and auth middleware.

### Dependencies
- Called by: `main` (wiring)
- Calls: `auth` (middleware), `vault` (upload), `signing` (sign), `sharing` (share), `transfer` (transfer)

### Public API

```go
type Server struct { ... }

func NewServer(auth *auth.AuthService, vault *vault.VaultService,
    signing *signing.SigningService, sharing *sharing.SharingService,
    transfer *transfer.TransferService) *Server
func (s *Server) ListenAndServeTLS(certFile, keyFile string) error
func (s *Server) Routes() http.Handler                                      // mux with all routes
func (s *Server) GetInsecureTLSConfig() *tls.Config
```

### Rules Triggered
- `fips-go-tls-*` (InsecureSkipVerify, MaxVersion pinning, MinVersion TLS 1.0, hardcoded cipher suites, hardcoded curves)
- `fips-go-exp-cipher-00100` through `00201` (cipher suite analysis)
- `fips-go-exp-tls-00100` through `00200` (TLS version analysis)
- `fips-go-pqc-exp-00100`, `00101` (CurvePreferences blocking PQC)
- `fips-go-pqc-jwt-00400` (X.509 cert operations)

---

## Build Configuration Files

### Dockerfile
```dockerfile
FROM golang:1.21
ENV GOEXPERIMENT=boringcrypto
# ... build steps
```
Triggers `fips-go-pqc-exp-00500` (BoringCrypto deprecation)

### Makefile
```makefile
run:
    GODEBUG=tlsmlkem=0 go run ./...
```
Triggers `fips-go-pqc-exp-00200` (PQC disabled via GODEBUG)
