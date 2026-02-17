# Data Model: Document Vault Service (Non-FIPS Example)

**Branch**: `001-non-fips-pqc-app` | **Date**: 2026-02-17

## Overview

This data model describes the key entities in the document vault microservice. The service is structured as a runnable microservice with HTTP/gRPC endpoints. Entities are Go structs stored in in-memory maps (no real database) and flow through the document lifecycle: register → authenticate → upload/encrypt → sign → share → transfer. Each entity participates in cryptographic operations that trigger specific Konveyor rule violations.

## Entities

### User

Represents an authenticated user of the vault service.

- **ID**: Unique identifier
- **Email**: User email address (hashed for lookup using weak hash — triggers SHA-1/MD5 rules)
- **PasswordHash**: Stored password hash (using bcrypt or argon2 — triggers x/crypto KDF rules)
- **RSAKey**: RSA private key for document signing (triggers PQC inventory)
- **ECDSAKey**: ECDSA private key for document signing (triggers PQC inventory)
- **Ed25519Key**: Ed25519 key for document signing (triggers PQC inventory)
- **CurveKey**: Curve25519 key for key exchange (triggers x/crypto curve rules)

### Document

Represents an encrypted document stored in the vault.

- **ID**: Unique identifier
- **OwnerID**: Reference to User
- **Name**: Document name (plaintext metadata)
- **EncryptedContent**: Encrypted file bytes (encrypted with various non-FIPS algorithms)
- **EncryptionAlgorithm**: Which algorithm was used (DES, Blowfish, Twofish, ChaCha20, NaCl, etc.)
- **Signature**: Digital signature over document content
- **SignatureAlgorithm**: Which signing scheme was used (RSA, ECDSA, Ed25519, DSA)
- **Checksum**: File integrity hash (using weak or strong hash algorithms)
- **CreatedAt**: Timestamp

### SharedAccess

Represents shared access to a document between users via key exchange.

- **DocumentID**: Reference to Document
- **OwnerID**: Reference to sharing User
- **RecipientID**: Reference to receiving User
- **EncryptedKey**: Document encryption key, re-encrypted for recipient using NaCl box or ECDH
- **KeyExchangeMethod**: Which key exchange was used (Curve25519, ECDH P-256, NaCl box)

### Session

Represents an authenticated session with JWT tokens.

- **Token**: JWT token string
- **SigningMethod**: JWT signing algorithm (RS256, PS256, ES256, EdDSA, HS256)
- **Claims**: Token claims (user ID, role, expiry)
- **IssuedAt**: Token creation time

### TransferJob

Represents a file transfer operation (SSH/PGP).

- **ID**: Unique identifier
- **DocumentID**: Reference to Document
- **Protocol**: Transfer protocol (SSH, PGP)
- **SSHConfig**: SSH client configuration (triggers ssh rules)
- **PGPKeyring**: PGP keyring for encryption (triggers openpgp rules)
- **Status**: Transfer state

## Relationships

```
User ──1:N──> Document (ownership)
User ──1:N──> Session (authentication)
User ──M:N──> Document (via SharedAccess)
Document ──1:N──> SharedAccess (sharing)
Document ──1:N──> TransferJob (transfers)
```

## State Transitions

### Document Lifecycle (maps to HTTP endpoints)
```
Created (POST /api/documents)
  → Encrypted (vault.Encrypt*)
    → Signed (POST /api/documents/{id}/sign → signing.Sign*)
      → [Shared] (POST /api/documents/{id}/share → sharing.ShareDocument)
        → [Transferred] (POST /api/documents/{id}/transfer → transfer.TransferDocument)
```

### Session Lifecycle
```
Issued → Active → Expired
```

## Cryptographic Operations by Entity

| Entity | Operation | Anti-Pattern | Rule Category |
|--------|-----------|-------------|---------------|
| User | Password hashing | bcrypt, argon2 (non-FIPS) | x/crypto KDF |
| User | Email hashing | MD5, SHA-1 (weak) | Weak algorithms |
| User | Key generation | RSA, ECDSA, Ed25519 (quantum-vulnerable) | PQC inventory |
| Document | File encryption | Blowfish, Twofish, DES, ChaCha20, NaCl (non-FIPS) | x/crypto ciphers, weak algorithms |
| Document | Signing | RSA-PKCS1v15, ECDSA, Ed25519, DSA (quantum-vulnerable) | PQC inventory |
| Document | Checksumming | MD5, SHA-1 (weak), Blake2b (non-FIPS) | Weak algorithms, x/crypto hashes |
| SharedAccess | Key exchange | Curve25519, NaCl box, ECDH (quantum-vulnerable, non-FIPS) | x/crypto curves, PQC inventory |
| Session | JWT signing | RS256, PS256, ES256, EdDSA (quantum-vulnerable) | PQC JWT signatures |
| Session | Token generation | math/rand (insecure PRNG) | Operational security |
| TransferJob | SSH connection | x/crypto/ssh (non-FIPS ciphers) | x/crypto protocols |
| TransferJob | PGP encryption | x/crypto/openpgp (requires analysis) | x/crypto protocols |
