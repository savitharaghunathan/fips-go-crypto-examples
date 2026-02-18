# Data Model: Non-FIPS Compliant App (Simplified)

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-18

## Entities

### User (auth package)

| Field | Type | Description |
|-------|------|-------------|
| ID | string | UUID v4, generated at registration |
| Email | string | Unique identifier, map key |
| PasswordHash | string | bcrypt hash (FIPS issue #1) |

- **Storage**: In-memory `map[string]*User`
- **Lifecycle**: Created at registration, never deleted

### Claims (auth package, extends jwt.RegisteredClaims)

| Field | Type | Description |
|-------|------|-------------|
| UserID | string | Reference to User.ID |
| Role | string | "user" or "admin" |
| ExpiresAt | time | 24h after issuance |
| Issuer | string | "non-fips-vault-service" |

- **Storage**: Encoded in JWT token string, not persisted

## Key Pairs (auth package, generated at startup)

| Key Type | Purpose | Rule Triggered |
|----------|---------|---------------|
| RSA 2048-bit | JWT RS256 signing | fips-go-pqc-00100 (RSA), fips-go-pqc-jwt-00100 (JWT) |
| ECDSA P-256 | Alternate signing demo | fips-go-pqc-00101 |
| Ed25519 | Alternate signing demo | fips-go-pqc-00103 |

## Crypto Operations (crypto package, stateless)

No persistent entities. Each function takes input bytes and returns output bytes. The crypto package does not store state — it demonstrates crypto operations for static analysis.

## Relationships

```
User --[authenticates]--> Claims (JWT RS256)
  |
  +-- password hashed with bcrypt (FIPS #1)
  +-- JWT signed with RSA (PQC #4, #1)
  +-- alternate sigs: ECDSA (PQC #2), Ed25519 (PQC #3)

main.go --[calls]--> auth (register, authenticate, sign)
       \--[calls]--> crypto (encrypt, hash, derive, exchange)
           \--[each function triggers 1 rule]
```

## No Persistent Storage

All data is in-memory. No database, files, or external storage. The app exists solely as a Konveyor static analysis target.
