# Tasks: Non-FIPS Compliant App with PQC Vulnerabilities (Simplified)

**Input**: Design documents from `/specs/001-non-fips-pqc-app/`
**Prerequisites**: plan.md (required), spec.md (required for user stories), research.md, data-model.md, contracts/api-surface.md, quickstart.md

**Tests**: No test framework requested. Verification is via `go build ./...` (compilation) and `kantra analyze` (13 rule violations).

**Organization**: Tasks are grouped by user story. US1 (trigger 13 violations) and US2 (FIPS FIX comments) are implemented together since FR-008 requires inline comments as part of each violation.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (e.g., US1, US2)
- Include exact file paths in descriptions

## Path Conventions

All paths are relative to the repository root. The application lives in `non-fips-vault-service/` with `pkg/auth/` and `pkg/crypto/` subdirectories.

---

## Phase 1: Setup

**Purpose**: Clean the existing codebase down to the simplified 2-package structure. Remove unused packages, trim dependencies.

- [X] T001 Remove unused package directories: `non-fips-vault-service/pkg/vault/`, `non-fips-vault-service/pkg/signing/`, `non-fips-vault-service/pkg/sharing/`, `non-fips-vault-service/pkg/transfer/`, `non-fips-vault-service/pkg/server/`
- [X] T002 Create crypto package directory: `non-fips-vault-service/pkg/crypto/`
- [X] T003 Update `non-fips-vault-service/go.mod`: remove `golang.org/x/oauth2`, `google.golang.org/grpc` and all their indirect dependencies; keep only `go 1.21`, `golang.org/x/crypto v0.18.0`, `github.com/golang-jwt/jwt/v5 v5.2.0`. Run `go mod tidy` to resolve. This file triggers issue #13 (fips-go-pqc-version-00100) via the `go 1.21` directive.

---

## Phase 2: User Story 1 + User Story 2 — Trigger 13 Violations with FIPS FIX Comments (Priority: P1) MVP

**Goal**: Implement the 2 packages (`auth`, `crypto`) plus `main.go` that trigger exactly 13 Konveyor violations. Each violation includes an inline `// FIPS FIX:` comment (satisfying US2).

**Independent Test**: Run `kantra analyze --input ./non-fips-vault-service --rules ../fips-pqc-rules --target go` and verify exactly 13 violations. Verify each source line has a `// FIPS FIX:` comment.

### Implementation

- [X] T004 [P] [US1] Implement auth package in `non-fips-vault-service/pkg/auth/auth.go` with exactly 5 issues:
  - `NewAuthService()`: generate RSA 2048-bit, ECDSA P-256, Ed25519 key pairs (triggers fips-go-pqc-00100 for RSA). Add `// FIPS FIX: RSA is quantum-vulnerable. Migrate to ML-DSA (FIPS 204) for signatures or ML-KEM (FIPS 203) for encryption.`
  - `RegisterUser(email, password)`: hash password with `bcrypt.GenerateFromPassword()` (triggers fips-go-crypto-00701). Add `// FIPS FIX: Replace golang.org/x/crypto/bcrypt with PBKDF2-SHA256 via crypto/pbkdf2 (Go 1.24+) or golang.org/x/crypto/pbkdf2.`
  - `Authenticate(email, password)`: verify bcrypt hash, create JWT with `jwt.SigningMethodRS256` (triggers fips-go-pqc-jwt-00100). Add `// FIPS FIX: JWT RS256 is quantum-vulnerable. Plan migration to PQC JWT signing. Reduce token lifetimes as interim measure.`
  - `SignECDSA(data)`: sign with `ecdsa.Sign()` using P-256 key (triggers fips-go-pqc-00101). Add `// FIPS FIX: ECDSA is quantum-vulnerable. Migrate to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).`
  - `SignEd25519(data)`: sign with `ed25519.Sign()` (triggers fips-go-pqc-00103). Add `// FIPS FIX: Ed25519 is quantum-vulnerable. Migrate to ML-DSA (FIPS 204).`
  - Imports: `crypto/ecdsa`, `crypto/ed25519`, `crypto/elliptic`, `crypto/rand`, `crypto/rsa`, `crypto/sha256`, `github.com/golang-jwt/jwt/v5`, `golang.org/x/crypto/bcrypt`
  - Must NOT import: crypto/des, crypto/ecdh, or other x/crypto packages (those belong in crypto package)
  - Include User struct, Claims struct, in-memory user map, UUID generation helper

- [X] T005 [P] [US1] Implement crypto package in `non-fips-vault-service/pkg/crypto/crypto.go` with exactly 7 issues:
  - `EncryptChaCha20Poly1305(key, plaintext)`: encrypt with `chacha20poly1305.New()` (triggers fips-go-crypto-00400). Add `// FIPS FIX: Replace golang.org/x/crypto/chacha20poly1305 with AES-256-GCM via crypto/aes + crypto/cipher.`
  - `EncryptNaClBox(plaintext, peerPub, privKey)`: encrypt with `box.Seal()` (triggers fips-go-crypto-00801). Add `// FIPS FIX: Replace golang.org/x/crypto/nacl/box with AES-GCM for encryption + crypto/ecdh P-256 for key exchange.`
  - `HashBlake2b(data)`: hash with `blake2b.New256()` (triggers fips-go-crypto-00600). Add `// FIPS FIX: Replace golang.org/x/crypto/blake2b with crypto/sha256 or crypto/sha512.`
  - `DeriveKeyArgon2(password, salt)`: derive key with `argon2.IDKey()` (triggers fips-go-crypto-00700). Add `// FIPS FIX: Replace golang.org/x/crypto/argon2 with PBKDF2-SHA256 via crypto/pbkdf2 (Go 1.24+) or golang.org/x/crypto/pbkdf2.`
  - `KeyExchangeCurve25519(peerPub)`: compute shared secret with `curve25519.X25519()` (triggers fips-go-crypto-00500). Add `// FIPS FIX: Replace golang.org/x/crypto/curve25519 with crypto/ecdh using NIST P-256 curve.`
  - `EncryptDES(key, plaintext)`: encrypt with `des.NewCipher()` (triggers fips-go-weak-00100). Add `// FIPS FIX: DES is broken (56-bit key). Replace with AES-256-GCM via crypto/aes + crypto/cipher.`
  - `KeyExchangeECDH()`: generate keys with `ecdh.P256().GenerateKey()` and compute shared secret (triggers fips-go-pqc-00102). Add `// FIPS FIX: ECDH is quantum-vulnerable. Migrate to ML-KEM (FIPS 203). Consider hybrid ECDH+ML-KEM during transition.`
  - Imports: `crypto/des`, `crypto/ecdh`, `crypto/rand`, `golang.org/x/crypto/argon2`, `golang.org/x/crypto/blake2b`, `golang.org/x/crypto/chacha20poly1305`, `golang.org/x/crypto/curve25519`, `golang.org/x/crypto/nacl/box`
  - Must NOT import: bcrypt, crypto/rsa, crypto/ecdsa, crypto/ed25519, JWT (those belong in auth package)

- [X] T006 [US1] Rewrite `non-fips-vault-service/main.go` entry point:
  - Import `pkg/auth` and `pkg/crypto`
  - Create `AuthService`, register a demo user, authenticate to get JWT RS256 token
  - Call `SignECDSA` and `SignEd25519` with sample data, log results
  - Call all 7 crypto functions (`EncryptChaCha20Poly1305`, `EncryptNaClBox`, `HashBlake2b`, `DeriveKeyArgon2`, `KeyExchangeCurve25519`, `EncryptDES`, `KeyExchangeECDH`) with sample data, log results
  - No HTTP/gRPC server — just run demo flow and exit
  - Log summary: "13 crypto anti-patterns demonstrated (7 FIPS + 5 PQC + 1 go.mod)"

- [X] T007 [US1] Run `go mod tidy && go build ./...` in `non-fips-vault-service/` to verify compilation succeeds

**Checkpoint**: The application compiles, runs the demo flow, and triggers exactly 13 Konveyor violations. Each violation has an inline `// FIPS FIX:` comment. Both US1 and US2 are satisfied.

---

## Phase 3: Polish & Validation

**Purpose**: Final verification that exactly 13 violations are triggered and all FIPS FIX comments are accurate.

- [X] T008 Verify issue count: run `kantra analyze --input ./non-fips-vault-service --rules ../fips-pqc-rules --target go` and confirm exactly 13 violations (7 FIPS + 5 PQC + 1 go.mod). If count differs, adjust code to add/remove only the targeted imports and function calls.
- [X] T009 [P] Verify FIPS FIX comment accuracy: review each of the 13 `// FIPS FIX:` comments in `non-fips-vault-service/pkg/auth/auth.go` and `non-fips-vault-service/pkg/crypto/crypto.go` to confirm: (a) FIPS issues name the correct FIPS-approved replacement, (b) PQC issues reference the correct NIST standard (FIPS 203/204/205)
- [X] T010 Validate against `specs/001-non-fips-pqc-app/quickstart.md`: confirm build instructions work, file map matches actual files, expected violation table matches actual output
- [X] T011 [P] Remove or simplify `non-fips-vault-service/Dockerfile` and `non-fips-vault-service/Makefile` if they reference removed packages or outdated configurations

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies — can start immediately
- **US1+US2 (Phase 2)**: Depends on Setup completion — this is the MVP
- **Polish (Phase 3)**: Depends on Phase 2 completion

### Within Phase 2

- T004 (auth.go) and T005 (crypto.go) are marked [P] — they can run in parallel since they write to different files with no shared dependencies
- T006 (main.go) depends on T004 and T005 — it imports both packages
- T007 (compile check) depends on T006

### Parallel Opportunities

**Phase 1 (Setup)**:
```
T001 (remove dirs) → T002 (create crypto dir) → T003 (update go.mod)
Sequential — T003 needs clean state after removals
```

**Phase 2 (US1+US2)**:
```
T004 (auth.go) and T005 (crypto.go) — [P], different files, no dependencies
→ T006 (main.go) — imports both packages, must wait
→ T007 (compile check)
```

**Phase 3 (Polish)**:
```
T008 (kantra verify) → T010 (quickstart validate) — sequential
T009 (comment review) and T011 (cleanup) — [P], independent
```

---

## Implementation Strategy

### MVP First (Phase 1 + Phase 2)

1. Complete Phase 1: Setup (T001-T003)
2. Complete Phase 2: auth.go + crypto.go in parallel (T004-T005), then main.go (T006), then compile (T007)
3. **STOP and VALIDATE**: Run `go build ./...` — if it compiles, the MVP is done
4. 13 violations, 3 files, each with FIPS FIX comments

### Full Delivery

1. Phase 1 + Phase 2 → **MVP**: 13 violations, compilable, FIPS FIX comments
2. Phase 3 → Verify violation count with kantra, validate quickstart, cleanup

### Issue Checklist (from plan.md)

| # | Rule ID | File | Function | Category |
|---|---------|------|----------|----------|
| 1 | fips-go-crypto-00701 | auth.go | RegisterUser | FIPS |
| 2 | fips-go-crypto-00400 | crypto.go | EncryptChaCha20Poly1305 | FIPS |
| 3 | fips-go-crypto-00801 | crypto.go | EncryptNaClBox | FIPS |
| 4 | fips-go-crypto-00600 | crypto.go | HashBlake2b | FIPS |
| 5 | fips-go-crypto-00700 | crypto.go | DeriveKeyArgon2 | FIPS |
| 6 | fips-go-crypto-00500 | crypto.go | KeyExchangeCurve25519 | FIPS |
| 7 | fips-go-weak-00100 | crypto.go | EncryptDES | FIPS |
| 8 | fips-go-pqc-00100 | auth.go | NewAuthService | PQC |
| 9 | fips-go-pqc-00101 | auth.go | SignECDSA | PQC |
| 10 | fips-go-pqc-00103 | auth.go | SignEd25519 | PQC |
| 11 | fips-go-pqc-jwt-00100 | auth.go | Authenticate | PQC |
| 12 | fips-go-pqc-00102 | crypto.go | KeyExchangeECDH | PQC |
| 13 | fips-go-pqc-version-00100 | go.mod | `go 1.21` | go.mod |

---

## Notes

- [P] tasks = different files, no dependencies on incomplete tasks
- [Story] label maps task to specific user story for traceability
- US1 and US2 are combined in Phase 2 since FIPS FIX comments (US2) are written inline with each violation (US1) per FR-008
- No test framework — verification is `go build ./...` + `kantra analyze`
- The app has no HTTP/gRPC server — main.go runs a demo flow and exits
- Commit after each phase
