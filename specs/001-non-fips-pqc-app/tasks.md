# Tasks: Non-FIPS Compliant App with PQC Vulnerabilities

**Input**: Design documents from `/specs/001-non-fips-pqc-app/`
**Prerequisites**: plan.md (required), spec.md (required for user stories), research.md, data-model.md, contracts/api-surface.md, quickstart.md

**Tests**: No test framework requested. Verification is via `go build ./...` (compilation) and `kantra analyze` (rule violations).

**Organization**: Tasks are grouped by user story to enable independent implementation and testing of each story. Each phase builds incrementally on the previous, adding packages and updating service wiring.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (e.g., US1, US2, US3, US4)
- Include exact file paths in descriptions

## Path Conventions

All paths are relative to the repository root. The application lives in `non-fips-vault-service/` with a `pkg/` subdirectory per service layer.

---

## Phase 1: Setup

**Purpose**: Project initialization — directory structure, Go module, and build configuration files.

- [x] T001 Create project directory structure: `non-fips-vault-service/`, `non-fips-vault-service/pkg/auth/`, `non-fips-vault-service/pkg/vault/`, `non-fips-vault-service/pkg/signing/`, `non-fips-vault-service/pkg/sharing/`, `non-fips-vault-service/pkg/transfer/`, `non-fips-vault-service/pkg/server/`
- [x] T002 [P] Create Go module file with Go 1.21, require `golang.org/x/crypto` v0.18.0, `github.com/golang-jwt/jwt/v5`, `golang.org/x/oauth2`, `google.golang.org/grpc` in non-fips-vault-service/go.mod
- [x] T003 [P] Create Dockerfile with `FROM golang:1.21` and `ENV GOEXPERIMENT=boringcrypto` build flag (triggers fips-go-pqc-exp-00500) in non-fips-vault-service/Dockerfile
- [x] T004 [P] Create Makefile with `GODEBUG=tlsmlkem=0` run target (triggers fips-go-pqc-exp-00200) in non-fips-vault-service/Makefile

---

## Phase 2: User Story 1 — Run Konveyor Analysis and Get FIPS Violations (Priority: P1) MVP

**Goal**: Build the core crypto service packages that trigger 40+ FIPS rule violations across 6+ categories. This is the MVP — after this phase the app is scannable and produces a comprehensive Konveyor analysis report.

**Independent Test**: Run `kantra analyze --input ./non-fips-vault-service --rules ../fips-pqc-rules` and verify the report lists 40+ violations across at least 6 distinct rule categories (x/crypto packages, weak algorithms, PQC inventory, PQC JWT signatures, operational security, TLS configuration, key strength, Go version readiness).

### Implementation for User Story 1

- [x] T005 [P] [US1] Implement auth package with: JWT token creation (RS256, PS256, ES256, EdDSA, HS256 via golang-jwt/jwt/v5), password hashing (bcrypt, argon2 from x/crypto), insecure session ID generation (math/rand), OAuth2 config (x/oauth2), JWT validation middleware, user registration and authentication methods in non-fips-vault-service/pkg/auth/auth.go
- [x] T006 [P] [US1] Implement vault package with: file encryption (Blowfish, Twofish, CAST5, ChaCha20, Salsa20, ChaCha20-Poly1305, NaCl secretbox from x/crypto; DES, RC4, AES-CBC, AES-CFB from stdlib), file checksums (MD5, SHA-1), key derivation (HKDF, PBKDF2 with insufficient iterations), operational violations (hardcoded encryption key, hardcoded IV, static salt, GCM nonce reuse), document storage/retrieval in non-fips-vault-service/pkg/vault/vault.go
- [x] T007 [P] [US1] Implement signing package with: document signing (RSA PKCS1v15, RSA-PSS, ECDSA, Ed25519 from x/crypto, DSA, NaCl sign), weak key generation (RSA 1024-bit, P-224 curve), signature verification methods in non-fips-vault-service/pkg/signing/signing.go
- [x] T008 [US1] Implement server package with: HTTP routes for POST /api/register, POST /api/login, POST /api/documents, POST /api/documents/{id}/sign; JWT auth middleware on protected routes; insecure TLS config (InsecureSkipVerify=true, MaxVersion=tls.VersionTLS12, MinVersion=tls.VersionTLS10, hardcoded CipherSuites including RC4/3DES/CBC/ChaCha20-Poly1305, hardcoded CurvePreferences with X25519 without MLKEM). Server constructor accepts auth, vault, and signing services in non-fips-vault-service/pkg/server/server.go
- [x] T009 [US1] Implement main.go with: service initialization (auth, vault, signing), server wiring, HTTP server startup with TLS in non-fips-vault-service/main.go
- [x] T010 [US1] Run `go mod tidy` and `go build ./...` in non-fips-vault-service/ to verify Phase 2 compilation

**Checkpoint**: The application compiles and triggers 40+ FIPS violations across 6+ rule categories. US1 is independently testable via `kantra analyze`.

---

## Phase 3: User Story 2 — Identify Quantum-Vulnerable Algorithms for PQC Migration (Priority: P1)

**Goal**: Add the sharing package to cover the ECDH key exchange algorithm family, reaching 4+ distinct quantum-vulnerable algorithm families (RSA, ECDSA, Ed25519, ECDH) in the PQC migration inventory. Strengthens PQC rule coverage with Curve25519, NaCl box/auth, and Poly1305.

**Independent Test**: Run `kantra analyze` with PQC inventory rules (`--rules ../fips-pqc-rules/pqc-inventory.yaml --rules ../fips-pqc-rules/pqc-jwt-signatures.yaml`) and verify at least 4 quantum-vulnerable algorithm families are identified with PQC migration tags.

### Implementation for User Story 2

- [x] T011 [US2] Implement sharing package with: key exchange (Curve25519 from x/crypto, ECDH P-256 via crypto/ecdh), peer encryption (NaCl box from x/crypto/nacl/box), message authentication (NaCl auth from x/crypto/nacl/auth, Poly1305 from x/crypto/poly1305), vault integration to call GetDocumentKey and re-encrypt document keys for recipients, ShareDocument orchestration method in non-fips-vault-service/pkg/sharing/sharing.go
- [x] T012 [US2] Update server package to: add POST /api/documents/{id}/share route with ShareHandler calling sharing service, update Server constructor to accept sharing service parameter in non-fips-vault-service/pkg/server/server.go
- [x] T013 [US2] Update main.go to: initialize sharing service with vault dependency (`sharing.NewSharingService(vaultSvc)`), pass sharing service to server constructor in non-fips-vault-service/main.go
- [x] T014 [US2] Run `go mod tidy` and `go build ./...` in non-fips-vault-service/ to verify Phase 3 compilation

**Checkpoint**: PQC inventory now covers 5+ quantum-vulnerable algorithm families (RSA, ECDSA, Ed25519, DSA, ECDH). US2 is independently testable via `kantra analyze` with PQC rules.

---

## Phase 4: User Story 3 — Use Non-FIPS x/crypto Packages (Priority: P2)

**Goal**: Add the transfer package to cover SSH and OpenPGP from x/crypto, reaching 18+ distinct non-FIPS x/crypto package usages. Complements the existing order-notification-service by prioritizing x/crypto packages not already demonstrated.

**Independent Test**: Run `kantra analyze` with fips-xcrypto rules (`--rules ../fips-pqc-rules/fips-xcrypto.yaml`) and verify at least 8 distinct x/crypto package violations are reported.

### Implementation for User Story 3

- [x] T015 [US3] Implement transfer package with: SSH client connection (x/crypto/ssh with insecure host key callback), SSH key generation (ed25519, rsa), file transfer over SSH session, OpenPGP encryption/decryption (x/crypto/openpgp), TransferDocument orchestration method selecting SSH or PGP protocol in non-fips-vault-service/pkg/transfer/transfer.go
- [x] T016 [US3] Update server package to: add POST /api/documents/{id}/transfer route with TransferHandler calling transfer service, update Server constructor to accept transfer service parameter in non-fips-vault-service/pkg/server/server.go
- [x] T017 [US3] Update main.go to: initialize transfer service, pass transfer service to server constructor in non-fips-vault-service/main.go
- [x] T018 [US3] Run `go mod tidy` and `go build ./...` in non-fips-vault-service/ to verify Phase 4 compilation

**Checkpoint**: The application now imports 18+ distinct x/crypto packages across all service packages. US3 is independently testable via `kantra analyze` with fips-xcrypto rules.

---

## Phase 5: User Story 4 — Demonstrate Real-World Microservice with End-to-End Document Flow (Priority: P2)

**Goal**: Add gRPC service, demo lifecycle flow, and educational comments to create a realistic, end-to-end microservice structure where services call each other through interfaces and the full document lifecycle (register -> authenticate -> upload -> encrypt -> sign -> share -> transfer) is exercised.

**Independent Test**: Review `main.go` for service wiring with visible inter-service dependencies. Trace the document lifecycle flow through each package. Verify HTTP/gRPC endpoints expose the complete lifecycle. Compare with order-notification-service for domain and anti-pattern differentiation.

### Implementation for User Story 4

- [x] T019 [US4] Add gRPC VaultService implementation (EncryptDocument, SignDocument RPCs) with insecure gRPC credentials (grpc.NewServer with no TLS, grpc.WithInsecure dial option) in non-fips-vault-service/pkg/server/server.go
- [x] T020 [US4] Add demo lifecycle flow function in main.go that exercises the full document lifecycle on startup: register user (auth.RegisterUser) -> authenticate (auth.Authenticate) -> upload document (vault.StoreDocument with encryption) -> sign document (signing.SignDocument) -> share with peer (sharing.ShareDocument) -> transfer via SSH/PGP (transfer.TransferDocument), with logging at each step in non-fips-vault-service/main.go
- [x] T021 [US4] Add GET /health endpoint returning service status in non-fips-vault-service/pkg/server/server.go
- [x] T022 [P] [US4] Add source code comments across all pkg/ files referencing specific rule IDs (e.g., `// Triggers fips-go-crypto-00200: Blowfish is not FIPS-approved`) for educational cross-referencing per SC-006

**Checkpoint**: All service packages are wired together with visible inter-service dependencies. The demo flow exercises the complete document lifecycle end-to-end. US4 is testable by reviewing source structure and tracing the lifecycle flow.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Final compilation, dependency resolution, and validation against quickstart instructions.

- [x] T023 Run `go mod tidy` to finalize all dependencies and generate go.sum in non-fips-vault-service/
- [x] T024 Run `go build ./...` for final compilation verification in non-fips-vault-service/
- [x] T025 Validate against quickstart.md: verify build instructions work, confirm project structure matches documentation, review expected rule coverage table

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies — can start immediately
- **US1 (Phase 2)**: Depends on Setup completion — this is the MVP
- **US2 (Phase 3)**: Depends on US1 completion (sharing.go imports vault types from Phase 2)
- **US3 (Phase 4)**: Depends on US1 completion (transfer.go is independent, but server/main updates need Phase 2 base)
- **US4 (Phase 5)**: Depends on US2 and US3 completion (demo flow calls all services, gRPC uses vault+signing)
- **Polish (Phase 6)**: Depends on all user stories being complete

### User Story Dependencies

- **US1 (P1)**: Can start after Setup — No dependencies on other stories. **MVP target.**
- **US2 (P1)**: Depends on US1 — sharing package calls vault.GetDocumentKey; server/main updates build on Phase 2 base
- **US3 (P2)**: Depends on US1 — transfer package is independent but server/main updates build on Phase 2 base. Can run in parallel with US2 if server.go updates are coordinated.
- **US4 (P2)**: Depends on US2 + US3 — demo flow requires all 5 service packages to be wired

### Within Each User Story

- Leaf service packages (auth, vault, signing, transfer) before server/main wiring
- Server route additions before main.go wiring updates
- Compilation check after all code changes in that phase

### Parallel Opportunities

**Phase 1 (Setup)**:
```
T001 (directory structure) → T002, T003, T004 can run in parallel
```

**Phase 2 (US1 — leaf services)**:
```
T005 (auth), T006 (vault), T007 (signing) — all [P], different files, no dependencies
→ T008 (server) — imports auth, vault, signing
→ T009 (main.go) — imports all packages
→ T010 (compile check)
```

**Phase 3 + Phase 4 (US2 + US3 — can run in parallel if coordinated)**:
```
T011 (sharing) and T015 (transfer) — different files, no dependencies between them
→ T012/T016 (server updates) — must be sequenced if both touch server.go
→ T013/T017 (main updates) — must be sequenced if both touch main.go
→ T014/T018 (compile checks)
```

**Phase 5 (US4)**:
```
T019 (gRPC), T020 (demo flow), T021 (health endpoint) — touch server.go and main.go, sequential
T022 (comments) — [P], can run alongside other US4 tasks since it touches pkg/ files not main/server
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1: Setup (T001-T004)
2. Complete Phase 2: US1 — auth, vault, signing, server, main (T005-T010)
3. **STOP and VALIDATE**: Run `go build ./...` and `kantra analyze` to verify 40+ violations across 6+ categories
4. This is the minimum viable demonstration app

### Incremental Delivery

1. Phase 1 + Phase 2 → **MVP**: 40+ FIPS violations, scannable by Konveyor
2. Add Phase 3 (US2) → PQC migration inventory with 5+ algorithm families
3. Add Phase 4 (US3) → 18+ x/crypto package usages, SSH/PGP coverage
4. Add Phase 5 (US4) → Full microservice structure with demo flow and gRPC
5. Phase 6 → Final polish and quickstart validation
6. Each phase adds rule coverage without breaking previous functionality

### Rule Coverage Buildup

| After Phase | Estimated Violations | Categories Covered | x/crypto Packages |
|-------------|---------------------|-------------------|-------------------|
| Phase 2 (US1 MVP) | ~48 | 8+ (all core) | 14 |
| Phase 3 (US2) | ~55 | 8+ | 18 |
| Phase 4 (US3) | ~58 | 8+ | 20 |
| Phase 5 (US4) | ~60+ | 9+ (incl. experimental) | 20 |

---

## Notes

- [P] tasks = different files, no dependencies on incomplete tasks
- [Story] label maps task to specific user story for traceability
- No test framework — verification is `go build ./...` + `kantra analyze`
- Each compilation check task (T010, T014, T018) validates the phase compiles cleanly
- Code comments (T022) reference rule IDs per spec assumption: "Comments and documentation in the source code will reference rule IDs for educational cross-referencing"
- Avoid: vague tasks, same file conflicts, cross-story dependencies that break independence
- Commit after each phase or logical group of tasks
