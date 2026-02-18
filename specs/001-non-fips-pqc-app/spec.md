# Feature Specification: Non-FIPS Compliant App with PQC Vulnerabilities

**Feature Branch**: `001-non-fips-pqc-app`
**Created**: 2026-02-17
**Status**: Draft
**Input**: User description: "I need a non-compliant FIPS app example that I can later use Konveyor to migrate. I also want to demonstrate PQC."

## Clarifications

### Session 2026-02-17

- Q: How realistic should the microservice implementation be? → A: Runnable microservice structure with HTTP/gRPC endpoints, `main.go` wires services together (auth → vault → sharing → transfer), packages call each other through service interfaces. Mirrors the existing order-notification-service pattern. Won't connect to real infrastructure but structurally resembles a deployable service.
- Q: Should the service flow demonstrate a specific end-to-end business operation? → A: Document lifecycle flow — register user → authenticate (JWT) → upload document → encrypt in vault → sign document → share with peer (key exchange) → transfer via SSH/PGP. Each step uses a different package and chains to the next.

### Session 2026-02-18

- Q: Should the app remain a multi-package microservice or be simplified to a flat structure? → A: 2-3 packages (e.g., auth, crypto) — simplified service structure. Additionally, the Go 1.24 go.mod version rule (fips-go-pqc-version-00100) must be included on top of the 7 FIPS + 5 PQC issues, making 13 total flagged issues.
- Q: Which 7 specific FIPS violations should the app trigger? → A: (1) bcrypt (fips-go-crypto-00701), (2) chacha20poly1305 (fips-go-crypto-00400), (3) nacl/box (fips-go-crypto-00801), (4) blake2b (fips-go-crypto-00600), (5) argon2 (fips-go-crypto-00700), (6) curve25519 (fips-go-crypto-00500), (7) DES (crypto-weak-algorithms). Covers password hashing, AEAD, public-key crypto, hashing, KDF, key exchange, and weak std-lib cipher.
- Q: Which 5 specific PQC violations should the app trigger? → A: (1) RSA crypto (fips-go-pqc-00100), (2) ECDSA signing (fips-go-pqc-00101), (3) Ed25519 signing (fips-go-pqc-00103), (4) JWT RSA signatures (fips-go-pqc-jwt-00100), (5) ECDH key exchange (fips-go-pqc-00102). Covers the most common quantum-vulnerable patterns with clear NIST PQC replacements (ML-KEM, ML-DSA, SLH-DSA).
- Q: What does "fixable" mean for the 13 issues? → A: Inline fix comments — each violation has a `// FIPS FIX:` comment showing the FIPS-approved replacement code directly in the source file.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Run Konveyor Analysis and Get Exactly 13 Violations (Priority: P1)

A developer or security auditor runs the Konveyor analyzer (kantra) against this example application and receives a report of exactly 13 violations: 7 FIPS, 5 PQC, and 1 go.mod version rule. Each violation includes inline `// FIPS FIX:` comments showing the remediation path.

**Why this priority**: This is the core purpose of the application — to be a focused, scannable target that produces a predictable, well-documented set of Konveyor findings.

**Independent Test**: Run `kantra analyze` against the application with the fips-pqc-rules ruleset and verify exactly 13 violations are reported.

**Acceptance Scenarios**:

1. **Given** the example application source code, **When** a user runs Konveyor analysis with fips-pqc-rules, **Then** the report lists exactly 7 FIPS violations (bcrypt, chacha20poly1305, nacl/box, blake2b, argon2, curve25519, DES)
2. **Given** the analysis report, **When** a user reviews PQC findings, **Then** exactly 5 PQC violations are reported (RSA, ECDSA, Ed25519, JWT RSA, ECDH) with PQC=Migration-Required tags
3. **Given** the analysis report, **When** a user checks go.mod rules, **Then** the Go version rule (fips-go-pqc-version-00100) fires due to Go 1.21 directive
4. **Given** any violation in the report, **When** a developer opens the source file, **Then** a `// FIPS FIX:` inline comment shows the FIPS-approved replacement code

---

### User Story 2 - Understand and Fix Each Violation (Priority: P1)

A developer uses the inline `// FIPS FIX:` comments to understand what each violation means and how to remediate it. Each fix replaces a non-compliant algorithm/package with its FIPS-approved alternative.

**Why this priority**: The app must be educational — each issue should teach the developer what's wrong and how to fix it.

**Independent Test**: For each of the 13 violations, verify that applying the suggested fix would eliminate the Konveyor finding.

**Acceptance Scenarios**:

1. **Given** each FIPS violation, **When** a developer reads the `// FIPS FIX:` comment, **Then** the replacement code compiles and uses only FIPS-approved packages/algorithms
2. **Given** each PQC violation, **When** a developer reads the `// FIPS FIX:` comment, **Then** the comment references the NIST PQC replacement standard (ML-KEM, ML-DSA, or SLH-DSA)

---

### Edge Cases

- What happens when Konveyor rules are updated with new patterns — does the app still trigger exactly the expected 13 violations?
- How does the app behave when analyzed with only a subset of the rule files (e.g., PQC-only rules)?

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The application MUST trigger exactly 7 FIPS violations using these non-FIPS packages/algorithms: (1) `golang.org/x/crypto/bcrypt` — non-FIPS password hashing, (2) `golang.org/x/crypto/chacha20poly1305` — non-FIPS AEAD, (3) `golang.org/x/crypto/nacl/box` — non-FIPS public-key authenticated encryption, (4) `golang.org/x/crypto/blake2b` — non-FIPS hash, (5) `golang.org/x/crypto/argon2` — non-FIPS KDF, (6) `golang.org/x/crypto/curve25519` — non-FIPS key exchange, (7) `crypto/des` — weak/deprecated std-lib cipher
- **FR-002**: The application MUST trigger exactly 5 PQC violations: (1) RSA crypto usage (fips-go-pqc-00100) — encryption/signing, (2) ECDSA signing (fips-go-pqc-00101), (3) Ed25519 signing (fips-go-pqc-00103), (4) JWT RSA signatures (fips-go-pqc-jwt-00100) — RS256 signing method, (5) ECDH key exchange (fips-go-pqc-00102)
- **FR-003**: The application MUST trigger the go.mod Go version rule (fips-go-pqc-version-00100) by using Go 1.21 directive, flagging lack of native PQC support
- **FR-004**: The application MUST be structured with 2-3 packages (e.g., `auth`, `crypto`) plus a `main.go` entry point, providing a simplified but realistic service structure where packages call each other through service interfaces
- **FR-005**: The application MUST be a separate, standalone module distinct from the existing order-notification-service, with its own `go.mod`, entry point, and package structure
- **FR-006**: The application MUST target Go 1.21 in `go.mod`, which predates native FIPS 140-3 support (Go 1.24+), representing a real-world pre-migration codebase
- **FR-007**: The application MUST compile and build successfully (it won't connect to real infrastructure, but code must use actual crypto operations, not thin wrappers)
- **FR-008**: Every violation MUST have an inline `// FIPS FIX:` comment showing the FIPS-approved replacement code
- **FR-009**: The application MUST include JWT authentication using RS256 (SigningMethodRS256) to trigger the pqc-jwt-signatures rule

### Key Entities

- **Cryptographic Operation**: A usage of a cryptographic algorithm (encryption, signing, hashing, key exchange) within the application, characterized by its algorithm, key size, and compliance status
- **Rule Violation**: A finding from Konveyor analysis mapping an application code location to a specific fips-pqc-rule, with severity, category, and remediation guidance
- **PQC Migration Item**: A quantum-vulnerable algorithm usage that requires planning for post-quantum replacement, mapped to the corresponding NIST FIPS standard

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Konveyor analysis of the application produces exactly 7 FIPS violations, 5 PQC violations, and 1 go.mod version violation (13 total)
- **SC-002**: All 5 PQC issues identify quantum-vulnerable algorithm families with PQC=Migration-Required tags in the analysis output
- **SC-003**: All 13 issues are fixable — each violation has a clear, actionable remediation path
- **SC-004**: 100% of violations in the analysis report include actionable remediation guidance pointing to FIPS-approved alternatives
- **SC-005**: The go.mod Go version rule (fips-go-pqc-version-00100) fires due to Go 1.21 directive
- **SC-006**: A developer unfamiliar with the project can understand the application's purpose and identify the intentional violations within 15 minutes of reviewing the source code

## Assumptions

- Go 1.21 is an explicit requirement (FR-006), representing a pre-FIPS-native codebase that lacks Go 1.24+ features like native ML-KEM and GODEBUG fips140 mode
- The application uses 2-3 packages (e.g., `auth`, `crypto`) — simplified from the original 6-package microservice design
- The fips-pqc-rules ruleset in the sibling directory will be used as the analysis ruleset
- The app triggers exactly 13 issues total: 7 FIPS + 5 PQC + 1 go.mod version rule — no more, no less
- JWT authentication uses `github.com/golang-jwt/jwt/v5` with RS256 to trigger the pqc-jwt-signatures rule
- Each violation has an inline `// FIPS FIX:` comment showing the remediation — no separate fixed branch needed
