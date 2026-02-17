# Quickstart: Document Vault Service (Non-FIPS Example)

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-17

## Purpose

This application is an **intentionally non-FIPS-compliant** microservice designed to be analyzed by Konveyor (kantra) with the fips-pqc-rules ruleset. It demonstrates cryptographic anti-patterns in a realistic document vault microservice with HTTP/gRPC endpoints, inter-service wiring, and an end-to-end document lifecycle flow.

The app is structured as a **runnable microservice** — services call each other through interfaces, endpoints exercise real crypto operations, and `main.go` wires everything together. It won't connect to real infrastructure but mirrors how an actual outdated microservice would be built.

## Prerequisites

- Go 1.21+
- Konveyor Analyzer CLI (kantra) — for running analysis
- The `fips-pqc-rules` ruleset (sibling directory)

## Build

```bash
cd non-fips-vault-service
go build ./...
```

The application compiles and is structured as a runnable microservice.

## Run Konveyor Analysis

```bash
# Analyze with all core rules
kantra analyze \
  --input ./non-fips-vault-service \
  --output ./analysis-output \
  --rules ../fips-pqc-rules

# Analyze with specific rule categories
kantra analyze \
  --input ./non-fips-vault-service \
  --output ./analysis-pqc \
  --rules ../fips-pqc-rules/pqc-inventory.yaml \
  --rules ../fips-pqc-rules/pqc-jwt-signatures.yaml

# Analyze x/crypto usage only
kantra analyze \
  --input ./non-fips-vault-service \
  --output ./analysis-xcrypto \
  --rules ../fips-pqc-rules/fips-xcrypto.yaml
```

## Expected Output

The analysis should produce **60+ rule violations** across these categories:

| Category | Expected Violations |
|----------|-------------------|
| x/crypto packages (fips-xcrypto) | 18+ |
| PQC inventory | 7+ |
| PQC JWT signatures | 6+ |
| TLS configuration | 6+ |
| Weak algorithms | 5+ |
| Operational security | 5+ |
| Key strength | 4+ |
| Go version readiness | 1 |
| Experimental rules | 8+ |

## Project Structure

```
non-fips-vault-service/
├── main.go                    # Entry point — wires services, starts HTTP/gRPC, runs demo flow
├── go.mod                     # Go 1.21 module with x/crypto, golang-jwt, oauth2, grpc
├── pkg/
│   ├── auth/auth.go          # JWT auth (RS256, PS256, ES256, EdDSA, HS256), bcrypt, argon2, OAuth2
│   │                          # Provides auth middleware for protected routes
│   ├── vault/vault.go        # File encryption (Blowfish, Twofish, ChaCha20, NaCl, DES, RC4)
│   │                          # Called by server (upload), sharing (re-encrypt keys)
│   ├── signing/signing.go    # Document signing (RSA, ECDSA, Ed25519, DSA, NaCl sign)
│   │                          # Called by server after vault encrypts document
│   ├── sharing/sharing.go    # Key exchange (Curve25519, NaCl box, ECDH, Poly1305)
│   │                          # Calls vault to get/re-encrypt document keys for peers
│   ├── transfer/transfer.go  # File transfer (SSH, OpenPGP)
│   │                          # Final step in document lifecycle
│   └── server/server.go      # HTTP/gRPC server with TLS misconfigurations
│                               # Routes: /api/register, /api/login, /api/documents,
│                               # /api/documents/{id}/sign|share|transfer
├── Dockerfile                 # Build config with GOEXPERIMENT=boringcrypto
└── Makefile                   # Build with GODEBUG settings
```

## Comparison with Existing Examples

| Aspect | Order-Notification-Service | This App (Document Vault) |
|--------|---------------------------|--------------------------|
| Domain | Order processing + notifications | Document encryption + sharing |
| x/crypto focus | 6 packages (argon2, blake2b, chacha20poly1305, pbkdf2, scrypt, sha3) | 18+ packages (NaCl, curve25519, bcrypt, blowfish, twofish, ssh, openpgp, etc.) |
| PQC coverage | 2 algorithm families (RSA, ECDSA) | 7+ families (RSA, ECDSA, ECDH, Ed25519, DSA, elliptic, DH) |
| JWT patterns | None (custom HMAC token) | Full JWT library (RS256, PS256, ES256, EdDSA, HS256) |
| Experimental rules | None | 8+ (cipher suites, TLS versions, BoringCrypto, GODEBUG) |

## Next Steps After Analysis

1. Review the Konveyor analysis output to understand all violations
2. Use the violation reports to plan a FIPS 140-3 migration
3. Reference the fips-pqc-rules README for remediation guidance per rule
4. Consider Go 1.24+ upgrade path for native FIPS mode and ML-KEM support
