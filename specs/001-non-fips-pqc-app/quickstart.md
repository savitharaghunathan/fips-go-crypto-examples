# Quickstart: Non-FIPS Compliant App

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-18

## Purpose

An **intentionally non-FIPS-compliant** Go application with exactly 13 flagged issues (7 FIPS + 5 PQC + 1 go.mod). Each issue has an inline `// FIPS FIX:` comment showing the remediation. Designed for Konveyor (kantra) analysis with the fips-pqc-rules ruleset.

## Prerequisites

- Go 1.21+
- Konveyor CLI (`kantra`) for analysis
- The `fips-pqc-rules` ruleset (sibling directory)

## Build

```bash
cd non-fips-vault-service
go build -o vault-service .
```

## Analyze with Konveyor

```bash
kantra analyze \
  --input ./non-fips-vault-service \
  --rules ../fips-pqc-rules \
  --target go
```

### Expected: Exactly 13 Violations

| Category | Count | Rule IDs |
|----------|-------|----------|
| FIPS x/crypto | 6 | fips-go-crypto-00400, 00500, 00600, 00700, 00701, 00801 |
| FIPS weak algo | 1 | fips-go-weak-00100 (DES) |
| PQC inventory | 4 | fips-go-pqc-00100, 00101, 00102, 00103 |
| PQC JWT sigs | 1 | fips-go-pqc-jwt-00100 (RS256) |
| PQC Go version | 1 | fips-go-pqc-version-00100 |
| **Total** | **13** | |

## File Map

| File | Issues | Types |
|------|--------|-------|
| `go.mod` | 1 | Go 1.21 version (PQC) |
| `pkg/auth/auth.go` | 5 | 1 FIPS (bcrypt) + 4 PQC (RSA, ECDSA, Ed25519, JWT RS256) |
| `pkg/crypto/crypto.go` | 7 | 6 FIPS (chacha20poly1305, nacl/box, blake2b, argon2, curve25519, DES) + 1 PQC (ECDH) |

## Understanding Violations

Each violation has an inline `// FIPS FIX:` comment in the source:
- **FIPS issues**: Names the FIPS-approved replacement package/algorithm
- **PQC issues**: References the NIST standard (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)
