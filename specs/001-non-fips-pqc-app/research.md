# Research: Non-FIPS Compliant App with PQC Vulnerabilities

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-17

## R1: Application Domain Choice

**Decision**: Document Vault / Secure File Sharing Service

**Rationale**: A document vault naturally requires diverse cryptographic operations — file encryption, document signing, key exchange for shared access, user authentication with JWT/OAuth, password hashing, SSH-based file transfer, and certificate management. This differs clearly from the existing order-notification-service and provides organic context for crypto anti-patterns rather than forcing them.

**Alternatives considered**:
- Secrets Management Service — too narrow, fewer natural touchpoints for x/crypto packages
- Certificate Authority / PKI Service — too specialized, less relatable for typical developers
- Chat/Messaging Service — would overlap with OTR protocol usage but felt less enterprise-relevant

## R2: x/crypto Package Coverage Strategy

**Decision**: Prioritize x/crypto packages NOT already demonstrated in the existing order-notification-service

**Rationale**: The existing app already imports `golang.org/x/crypto/argon2`, `blake2b`, `chacha20poly1305`, `pbkdf2`, `scrypt`, `sha3`. The parent `examples/` directory covers all x/crypto packages but only as isolated function calls, not in a realistic application context.

**Packages the new app MUST include (not in existing app)**:

| Package | Application Context | Rule IDs |
|---------|-------------------|----------|
| `nacl/box` | Peer-to-peer document sharing encryption | fips-go-crypto-00801 |
| `nacl/secretbox` | Local file encryption | fips-go-crypto-00802 |
| `nacl/sign` | Document signature verification | fips-go-crypto-00803 |
| `nacl/auth` | Message authentication for file transfer | fips-go-crypto-00804 |
| `curve25519` | Key agreement for shared access | fips-go-crypto-00500 |
| `bcrypt` | User password hashing | fips-go-crypto-00701 |
| `blowfish` | Legacy file encryption | fips-go-crypto-00200 |
| `twofish` | Alternative file encryption | fips-go-crypto-00201 |
| `cast5` | Legacy format support | fips-go-crypto-00202 |
| `salsa20` | Stream encryption for large files | fips-go-crypto-00301 |
| `chacha20` | Stream encryption | fips-go-crypto-00300 |
| `poly1305` | MAC for file integrity | fips-go-crypto-00401 |
| `ssh` | Secure file transfer | fips-go-crypto-00807 |
| `openpgp` | PGP-encrypted document import/export | fips-go-crypto-00806 |
| `ed25519` (x/crypto) | Document signing | fips-go-crypto-00501 |
| `hkdf` | Key derivation for file encryption keys | fips-go-crypto-00602 |

**Packages to include selectively (already in existing app but needed for context)**:

| Package | Why Re-include | Rule IDs |
|---------|---------------|----------|
| `chacha20poly1305` | File AEAD encryption context (different from existing) | fips-go-crypto-00400 |
| `argon2` | Password hashing alternative to bcrypt | fips-go-crypto-00700 |

## R3: PQC Rule Triggering Strategy

**Decision**: Demonstrate all 4+ quantum-vulnerable algorithm families in realistic contexts with JWT/token patterns

**Rationale**: The PQC inventory (9 rules) and JWT signatures (8 rules) are completely unrepresented in the existing app. These require specific code patterns.

**PQC Inventory coverage**:

| Algorithm Family | Application Context | Rule IDs |
|-----------------|-------------------|----------|
| RSA signing | JWT RS256 tokens, document signatures | fips-go-pqc-00100, fips-go-pqc-jwt-00100 |
| RSA-PSS signing | JWT PS256 tokens | fips-go-pqc-jwt-00101 |
| ECDSA signing | JWT ES256 tokens, document signatures | fips-go-pqc-00101, fips-go-pqc-jwt-00102 |
| ECDH key exchange | Shared document access key agreement | fips-go-pqc-00102 |
| Ed25519 | JWT EdDSA tokens, document signatures | fips-go-pqc-00103, fips-go-pqc-jwt-00103 |
| Elliptic curves | Key generation for various operations | fips-go-pqc-00104 |
| DSA | Legacy document signing | fips-go-pqc-00300 |
| Hash (SHA-256/512) | File checksums, key derivation | fips-go-pqc-00400 |
| AES | File encryption | fips-go-pqc-00500 |

**JWT library**: Use `github.com/golang-jwt/jwt/v5` for RS256, PS256, ES256, EdDSA, HS256 patterns.

**OAuth2/OIDC**: Import `golang.org/x/oauth2` and/or `github.com/coreos/go-oidc/v3` for rule fips-go-pqc-jwt-00300.

## R4: Weak Algorithms and Operational Security

**Decision**: Include standard library weak algorithms and operational issues in new contexts (not duplicating existing patterns)

**Rationale**: While the existing app covers DES, RC4, MD5, SHA-1, hardcoded keys, and math/rand, the new app can demonstrate these in different contexts (file encryption vs order processing) and add patterns not yet covered.

**New operational patterns to add**:
- Hardcoded key in `hmac.New()` (existing only covers `aes.NewCipher` and `des.NewCipher`)
- GCM nonce reuse vulnerability (rule fips-go-ops-00400 — not in existing app)
- `math/rand/v2` usage (newer pattern, rule fips-go-ops-00200)
- CFB/OFB/CTR modes (existing app only demonstrates CBC)

## R5: TLS Configuration Issues

**Decision**: Demonstrate TLS issues that complement the existing app's patterns

**Rationale**: The existing app covers InsecureSkipVerify, gRPC insecure, K8s insecure, and database sslmode=disable. The new app should focus on:

- Hardcoded cipher suites including non-FIPS ones (TLS_CHACHA20_POLY1305, TLS_RSA_WITH_AES) — triggers experimental fips-cipher-suites rules
- TLS version issues (MinVersion TLS 1.0/1.1) — triggers experimental fips-tls-versions rules
- CurvePreferences that block PQC — triggers experimental pqc-tls-curvepreferences rules
- MaxVersion capping at TLS 1.2 — triggers tls-rules and experimental rules

## R6: Experimental Rule Coverage

**Decision**: Include build/configuration patterns to trigger experimental rules where organic

**Rationale**: 26 experimental rules cover BoringCrypto, GODEBUG, hybrid PQC, third-party PQC libraries, and TLS configuration. Some can be triggered organically.

**Feasible experimental triggers**:

| Category | How to Trigger | Rule IDs |
|----------|---------------|----------|
| TLS cipher suites | Hardcoded cipher suite constants | fips-go-exp-cipher-00100 through 00201 |
| TLS versions | MinVersion/MaxVersion pinning | fips-go-exp-tls-00100 through 00200 |
| CurvePreferences | Hardcode X25519 without MLKEM | fips-go-pqc-exp-00100, 00101 |
| BoringCrypto | Dockerfile or Makefile with GOEXPERIMENT=boringcrypto | fips-go-pqc-exp-00500 |
| GODEBUG | Config file with GODEBUG=tlsmlkem=0 | fips-go-pqc-exp-00200 |

**Not feasible for this app** (requires Go 1.24+):
- crypto/mlkem usage (fips-go-pqc-exp-00700) — Go 1.21 target
- X25519MLKEM768 TLS config (fips-go-pqc-exp-00600) — Go 1.24+ constant

## R7: Go 1.21 Constraints

**Decision**: Target Go 1.21 with `golang.org/x/crypto` v0.18.0 (matching existing app)

**Rationale**: Go 1.21 predates native FIPS 140-3 support (Go 1.24+), `crypto/mlkem`, `crypto/hkdf`, `crypto/pbkdf2`, and `crypto/sha3`. This triggers the Go version readiness rule (fips-go-pqc-version-00100) and represents a realistic pre-migration codebase.

**Impact**: Cannot use `crypto/mlkem`, `crypto/hkdf` (stdlib), or `GODEBUG=fips140=on`. Must use x/crypto equivalents which is exactly what we want for rule triggering.

## R8: Project Structure

**Decision**: Organize as a Go module with `pkg/` subdirectories by functional area, mirroring the existing app's structure

**Rationale**: Consistent with the existing order-notification-service pattern. Each package represents a distinct service layer where crypto anti-patterns appear naturally.

**Proposed packages**:

| Package | Purpose | Primary Rules Triggered |
|---------|---------|----------------------|
| `pkg/auth` | JWT authentication, password hashing, session management | pqc-jwt-signatures, bcrypt/argon2, math/rand, operational |
| `pkg/vault` | File encryption/decryption with multiple algorithms | x/crypto ciphers (blowfish, twofish, cast5, chacha20, salsa20), weak algorithms (DES, RC4), operational (hardcoded keys) |
| `pkg/signing` | Document signing with multiple schemes | PQC inventory (RSA, ECDSA, Ed25519, DSA), NaCl sign |
| `pkg/sharing` | Peer-to-peer key exchange and shared encryption | NaCl box/secretbox, curve25519, ECDH, poly1305 |
| `pkg/transfer` | SSH-based file transfer and PGP import/export | ssh, openpgp |
| `pkg/server` | HTTPS server with TLS misconfigurations | TLS rules, experimental cipher/version/curve rules |

## R9: Rule Coverage Estimate

Based on research, the new app should trigger:

| Rule Category | File | Expected Triggers | Total Rules |
|--------------|------|-------------------|-------------|
| x/crypto packages | fips-xcrypto.yaml | 18+ | 36 |
| Weak algorithms | crypto-weak-algorithms.yaml | 5+ | 7 |
| Key strength | crypto-key-strength.yaml | 4+ | 7 |
| Operational security | crypto-operational.yaml | 5+ | 6 |
| PQC inventory | pqc-inventory.yaml | 7+ | 9 |
| PQC JWT signatures | pqc-jwt-signatures.yaml | 6+ | 8 |
| TLS configuration | tls-rules.yaml | 6+ | 14 |
| Go version | pqc-go-version.yaml | 1 | 1 |
| Experimental | experimental/*.yaml | 8+ | 26 |
| **Total** | | **60+** | **114** |

This exceeds the SC-001 target of 40+ violations and SC-005 target of 34+ distinct rules (30% of 112).
