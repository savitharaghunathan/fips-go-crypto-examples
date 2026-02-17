# Implementation Plan: Non-FIPS Compliant App with PQC Vulnerabilities

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-17 | **Spec**: [spec.md](./spec.md)
**Input**: Feature specification from `/specs/001-non-fips-pqc-app/spec.md`

## Summary

Build a "Document Vault Service" — an intentionally non-FIPS-compliant Go microservice that demonstrates cryptographic anti-patterns for Konveyor migration analysis. Structured as a runnable microservice with HTTP/gRPC endpoints and an end-to-end document lifecycle flow (register → authenticate → upload → encrypt → sign → share → transfer), where packages call each other through service interfaces. Complements the existing order-notification-service by focusing on x/crypto package usage (18+ packages), PQC-vulnerable algorithm inventory (7+ families), JWT signature patterns (RS256/PS256/ES256/EdDSA), and experimental rule triggers. Targets Go 1.21. Expected to trigger 60+ rule violations across 8+ categories.

## Technical Context

**Language/Version**: Go 1.21 (pre-FIPS 140-3 native support, pre-ML-KEM)
**Primary Dependencies**: `golang.org/x/crypto` v0.18.0, `github.com/golang-jwt/jwt/v5`, `golang.org/x/oauth2`, `google.golang.org/grpc`
**Storage**: N/A (in-memory maps simulating persistence — no real database)
**Testing**: `go build ./...` (compilation verification) + `kantra analyze` (rule verification)
**Target Platform**: Any (runnable microservice structure, won't connect to real infrastructure)
**Project Type**: Single Go module — runnable microservice
**Performance Goals**: N/A (demo service)
**Constraints**: Must compile with Go 1.21; must trigger 40+ Konveyor rule violations; packages must call each other through service interfaces forming a document lifecycle flow
**Scale/Scope**: ~6 packages, ~1000-1500 lines of Go code, 1 Dockerfile, 1 Makefile

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

The project constitution is a blank template with no project-specific gates defined. No violations to check.

**Pre-Phase 0**: PASS (no gates defined)
**Post-Phase 1**: PASS (no gates defined)

## Project Structure

### Documentation (this feature)

```text
specs/001-non-fips-pqc-app/
├── plan.md              # This file
├── spec.md              # Feature specification
├── research.md          # Phase 0: research findings
├── data-model.md        # Phase 1: entity definitions
├── quickstart.md        # Phase 1: build and analysis instructions
├── contracts/           # Phase 1: HTTP endpoints + Go package contracts
│   └── api-surface.md   # HTTP routes, gRPC services, and Go package APIs
├── checklists/          # Spec quality validation
│   └── requirements.md  # Checklist results
└── tasks.md             # Phase 2 output (/speckit.tasks command)
```

### Source Code (repository root)

```text
non-fips-vault-service/
├── main.go                      # Entry point — wires all services together, starts HTTP server
│                                #   and gRPC server, registers routes, runs document lifecycle demo
├── go.mod                       # Go 1.21, x/crypto v0.18.0, golang-jwt/jwt/v5, x/oauth2, grpc
├── go.sum                       # Dependency checksums
├── pkg/
│   ├── auth/
│   │   └── auth.go              # JWT auth service (RS256, PS256, ES256, EdDSA, HS256)
│   │                            #   Password hashing (bcrypt, argon2), session IDs (math/rand)
│   │                            #   OAuth2 config. Called by: server (middleware), main (wiring)
│   ├── vault/
│   │   └── vault.go             # File encryption service (Blowfish, Twofish, CAST5, ChaCha20,
│   │                            #   Salsa20, ChaCha20-Poly1305, NaCl secretbox, DES, RC4,
│   │                            #   AES-CBC, AES-CFB), checksums (MD5, SHA-1), key derivation
│   │                            #   (HKDF, PBKDF2). Called by: server (upload handler), sharing
│   ├── signing/
│   │   └── signing.go           # Document signing service (RSA, RSA-PSS, ECDSA, Ed25519 x/crypto,
│   │                            #   DSA, NaCl sign), weak keys (RSA 1024, P-224)
│   │                            #   Called by: vault (after encryption), server (sign endpoint)
│   ├── sharing/
│   │   └── sharing.go           # Peer-to-peer sharing service (Curve25519, ECDH P-256, NaCl box,
│   │                            #   NaCl auth, Poly1305). Calls vault to re-encrypt document keys.
│   │                            #   Called by: server (share endpoint)
│   ├── transfer/
│   │   └── transfer.go          # File transfer service (SSH client, OpenPGP encrypt/decrypt,
│   │                            #   SSH key generation). Called by: server (transfer endpoint)
│   └── server/
│       └── server.go            # HTTP/gRPC server with TLS misconfigurations. Registers routes:
│                                #   POST /api/register, POST /api/login, POST /api/documents,
│                                #   POST /api/documents/{id}/sign, POST /api/documents/{id}/share,
│                                #   POST /api/documents/{id}/transfer, GET /health
│                                #   Auth middleware validates JWT on protected routes.
│                                #   gRPC service for document operations.
│                                #   TLS: InsecureSkipVerify, MaxVersion TLS 1.2, MinVersion TLS 1.0,
│                                #   hardcoded cipher suites (RC4, 3DES, CBC, ChaCha20-Poly1305),
│                                #   hardcoded CurvePreferences (X25519 without MLKEM)
├── Dockerfile                   # GOEXPERIMENT=boringcrypto build flag
└── Makefile                     # GODEBUG=tlsmlkem=0 setting
```

**Structure Decision**: Single Go module in `non-fips-vault-service/` at the repository root. Mirrors the existing order-notification-service `pkg/` convention. Each package is a service layer with actual implementation logic. Services are wired together in `main.go` and call each other through Go interfaces — auth validates tokens for server middleware, vault encrypts documents then calls signing, sharing calls vault to re-encrypt keys, transfer receives documents from sharing/vault.

## Document Lifecycle Flow

This is the end-to-end flow that `main.go` wires and the HTTP endpoints expose:

```
1. REGISTER  → POST /api/register
   auth.HashPasswordBcrypt() or auth.HashPasswordArgon2()
   auth.GenerateSessionID()

2. LOGIN     → POST /api/login
   auth.ValidateToken() + auth.CreateTokenRS256/ES256/EdDSA()

3. UPLOAD    → POST /api/documents  [auth middleware]
   vault.EncryptBlowfish/Twofish/ChaCha20/NaCl/DES()
   vault.HashFileMD5() or vault.HashFileSHA1()
   vault.DeriveKeyHKDF() or vault.DeriveKeyPBKDF2()

4. SIGN      → POST /api/documents/{id}/sign  [auth middleware]
   signing.SignRSA/ECDSA/Ed25519/DSA/NaCl()

5. SHARE     → POST /api/documents/{id}/share  [auth middleware]
   sharing.ExchangeKeyCurve25519() or sharing.ExchangeKeyECDH()
   sharing.EncryptForPeer()  (NaCl box)
   sharing.AuthenticateMessage()  (Poly1305)

6. TRANSFER  → POST /api/documents/{id}/transfer  [auth middleware]
   transfer.ConnectSSH() + transfer.TransferFile()
   OR transfer.EncryptPGP()
```

### Service Dependency Graph

```
main.go
  ├── server.NewServer(auth, vault, signing, sharing, transfer)
  │     ├── auth middleware (JWT validation on all /api/* routes)
  │     ├── /api/register   → auth
  │     ├── /api/login      → auth
  │     ├── /api/documents  → vault → signing (auto-sign after encrypt)
  │     ├── /api/.../sign   → signing
  │     ├── /api/.../share  → sharing → vault (re-encrypt key for peer)
  │     └── /api/.../transfer → transfer
  ├── grpc.StartServer(vault, signing)  [gRPC with insecure config]
  └── demo flow: exercises lifecycle end-to-end on startup
```

## Rule Coverage Map

### By Package → Rule Category

| Package | x/crypto | Weak Algo | Key Strength | Operational | TLS | PQC Inventory | PQC JWT | Experimental |
|---------|----------|-----------|-------------|-------------|-----|---------------|---------|-------------|
| auth | argon2, bcrypt | — | — | math/rand, hardcoded key | — | — | RS256, PS256, ES256, EdDSA, HS256, OAuth2 | — |
| vault | chacha20, salsa20, chacha20poly1305, blowfish, twofish, cast5, nacl/secretbox, hkdf | DES, RC4, MD5, SHA-1, CBC, CFB | PBKDF2 iterations | hardcoded key, IV, salt, GCM nonce reuse | — | AES, Hash | — | — |
| signing | ed25519 (x/crypto), nacl/sign | — | RSA 1024, P-224 | — | — | RSA, ECDSA, Ed25519, DSA, elliptic | — | — |
| sharing | curve25519, nacl/box, nacl/auth, poly1305 | — | — | — | — | ECDH | — | — |
| transfer | ssh, openpgp | — | — | — | — | — | SSH keys | — |
| server | — | — | — | — | InsecureSkipVerify, MaxVersion, MinVersion, CipherSuites, CurvePreferences | — | X.509 certs | cipher suites, TLS versions, CurvePreferences |
| Dockerfile | — | — | — | — | — | — | — | boringcrypto |
| Makefile | — | — | — | — | — | — | — | GODEBUG |

### Expected Rule Count by Category

| Category | Rules Triggered | Target |
|----------|----------------|--------|
| fips-xcrypto.yaml (x/crypto packages) | ~18 | 8+ (FR-001) |
| pqc-inventory.yaml | ~7 | 4+ (FR-002) |
| pqc-jwt-signatures.yaml | ~6 | 4+ (FR-012) |
| crypto-weak-algorithms.yaml | ~5 | 3+ (FR-003) |
| crypto-operational.yaml | ~5 | 3+ (FR-004) |
| crypto-key-strength.yaml | ~4 | 2+ (FR-006) |
| tls-rules.yaml | ~6 | 3+ (FR-005) |
| pqc-go-version.yaml | 1 | 1 (FR-009) |
| experimental/*.yaml | ~8 | bonus |
| **Total** | **~60** | **40+ (SC-001)** |

## Complexity Tracking

No constitution violations to justify. The 6-package structure is the minimum needed to organize distinct service layers in the document lifecycle flow.
