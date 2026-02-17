# Feature Specification: Non-FIPS Compliant App with PQC Vulnerabilities

**Feature Branch**: `001-non-fips-pqc-app`
**Created**: 2026-02-17
**Status**: Draft
**Input**: User description: "I need a non-compliant FIPS app example that I can later use Konveyor to migrate. I also want to demonstrate PQC."

## Clarifications

### Session 2026-02-17

- Q: How realistic should the microservice implementation be? → A: Runnable microservice structure with HTTP/gRPC endpoints, `main.go` wires services together (auth → vault → sharing → transfer), packages call each other through service interfaces. Mirrors the existing order-notification-service pattern. Won't connect to real infrastructure but structurally resembles a deployable service.
- Q: Should the service flow demonstrate a specific end-to-end business operation? → A: Document lifecycle flow — register user → authenticate (JWT) → upload document → encrypt in vault → sign document → share with peer (key exchange) → transfer via SSH/PGP. Each step uses a different package and chains to the next.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Run Konveyor Analysis and Get FIPS Violations (Priority: P1)

A developer or security auditor runs the Konveyor analyzer (kantra) against this example application and receives a comprehensive report of FIPS 140 compliance violations. The report identifies every non-compliant cryptographic usage in the application, categorized by severity and violation type, giving the auditor a clear picture of the migration work required.

**Why this priority**: This is the core purpose of the application — to be a realistic, scannable target that produces meaningful Konveyor analysis output. Without triggering the rules, the app has no value.

**Independent Test**: Can be fully tested by running `kantra analyze` against the application with the fips-pqc-rules ruleset and verifying that violations are reported across all expected categories (weak algorithms, non-FIPS packages, operational security, TLS configuration, key strength).

**Acceptance Scenarios**:

1. **Given** the example application source code, **When** a user runs Konveyor analysis with the fips-pqc-rules, **Then** the analysis report lists violations across at least 6 distinct rule categories
2. **Given** the analysis report, **When** a user reviews the violations, **Then** each violation includes the file location, rule ID, description, and remediation guidance
3. **Given** the analysis report, **When** a user counts total violations, **Then** the app triggers at least 40 distinct rule violations covering both mandatory and potential categories

---

### User Story 2 - Identify Quantum-Vulnerable Algorithms for PQC Migration (Priority: P1)

A PQC migration planner runs Konveyor analysis and receives a separate inventory of all quantum-vulnerable cryptographic operations in the application. The inventory clearly distinguishes between algorithms vulnerable to Shor's algorithm (public-key: RSA, ECDSA, ECDH, DH) and those with reduced security under Grover's algorithm (symmetric: AES, SHA), and maps each to its NIST PQC replacement.

**Why this priority**: PQC demonstration is an explicit requirement. The app must showcase quantum-vulnerable patterns that represent real migration challenges organizations face.

**Independent Test**: Can be tested by running Konveyor with PQC inventory rules and verifying that quantum-vulnerable algorithm usage is flagged with appropriate PQC migration tags (PQC=Migration-Required, Quantum=Vulnerable).

**Acceptance Scenarios**:

1. **Given** the example application, **When** analyzed with PQC inventory rules, **Then** at least 4 distinct quantum-vulnerable algorithm families are identified (e.g., RSA signing, ECDSA signing, ECDH key exchange, DH key agreement)
2. **Given** the PQC analysis report, **When** a migration planner reviews it, **Then** each quantum-vulnerable finding references the corresponding NIST PQC replacement standard (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)
3. **Given** the application, **When** analyzed for JWT/token signature patterns, **Then** quantum-vulnerable signature schemes used in authentication flows are flagged

---

### User Story 3 - Use Non-FIPS x/crypto Packages (Priority: P2)

The application demonstrates usage of popular but non-FIPS-approved packages from `golang.org/x/crypto` that are commonly found in real-world applications. This provides migration examples for teams whose applications depend on these widely-used packages.

**Why this priority**: The existing order-notification-service example focuses on standard library misuse. This app should complement it by showcasing the x/crypto package migration path, which is a common real-world challenge and covers the largest rule category (34 rules).

**Independent Test**: Can be tested by running Konveyor with fips-xcrypto rules and verifying that non-FIPS x/crypto package usages are detected with their FIPS alternatives noted.

**Acceptance Scenarios**:

1. **Given** the application uses non-FIPS x/crypto packages, **When** analyzed with fips-xcrypto rules, **Then** at least 8 distinct x/crypto package violations are reported
2. **Given** the violations report, **When** a developer reviews it, **Then** each violation maps to a FIPS-approved alternative from the standard library

---

### User Story 4 - Demonstrate Real-World Microservice with End-to-End Document Flow (Priority: P2)

The application is structured as a realistic microservice (document vault) with an end-to-end document lifecycle flow: register user → authenticate via JWT → upload document → encrypt in vault → sign document → share with peer via key exchange → transfer via SSH/PGP. Each step chains through a different package, and packages call each other through service interfaces — mirroring how an actual outdated microservice would be built.

**Why this priority**: Realistic microservice structure with interconnected components makes the Konveyor migration demo compelling. Developers see crypto violations in real call chains, not isolated functions, which mirrors the migration challenges they face in their own codebases.

**Independent Test**: Can be tested by reviewing the application structure and confirming it has HTTP/gRPC endpoints, service wiring in `main.go`, and inter-package calls that form a coherent document lifecycle flow.

**Acceptance Scenarios**:

1. **Given** the application source code, **When** a developer reviews `main.go`, **Then** it initializes and wires together auth, vault, signing, sharing, transfer, and server services with visible inter-service dependencies
2. **Given** the application, **When** a developer traces the document lifecycle flow, **Then** each step (authenticate → encrypt → sign → share → transfer) calls through a different package using the previous step's output
3. **Given** the application, **When** compared to the existing order-notification-service, **Then** it covers a different application domain and demonstrates different anti-pattern categories (primarily x/crypto packages and PQC-specific patterns)

---

### Edge Cases

- What happens when Konveyor rules are updated with new patterns — does the app still trigger the expected violations?
- How does the app behave when analyzed with only a subset of the rule files (e.g., PQC-only rules)?
- What if the app is compiled with a Go version that doesn't support certain x/crypto packages — do the violations still appear in static analysis?

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The application MUST use at least 8 distinct non-FIPS packages from `golang.org/x/crypto` (e.g., chacha20, blake2b, nacl, argon2, curve25519, salsa20, poly1305, bcrypt)
- **FR-002**: The application MUST contain quantum-vulnerable public-key operations across at least 4 algorithm families: RSA signing, ECDSA signing, ECDH key exchange, and Ed25519 signatures
- **FR-003**: The application MUST include weak or deprecated standard library algorithms: DES, RC4, MD5, SHA-1, and unauthenticated cipher modes (CBC, CFB)
- **FR-004**: The application MUST contain operational security violations: hardcoded encryption keys, hardcoded IVs/nonces, static salts, and use of math/rand for security-sensitive operations
- **FR-005**: The application MUST include insecure TLS configurations: disabled certificate verification, version pinning that blocks TLS 1.3, and hardcoded cipher suites/curve preferences
- **FR-006**: The application MUST include key strength violations: RSA keys smaller than 2048 bits, use of deprecated P-224 curve, and insufficient PBKDF2 iterations
- **FR-007**: The application MUST be structured as a runnable microservice with HTTP/gRPC endpoints, where `main.go` wires services together (e.g., auth → vault → sharing → transfer) and packages call each other through service interfaces, mirroring the existing order-notification-service pattern
- **FR-008**: The application MUST be a separate, standalone module distinct from the existing order-notification-service, with its own entry point and package structure
- **FR-009**: The application MUST target Go 1.21, which predates native FIPS 140-3 support (Go 1.24+), representing a real-world pre-migration codebase
- **FR-010**: The application MUST compile and build successfully as a structurally complete microservice (it won't connect to real infrastructure, but its code structure must resemble a deployable service with actual implementation logic, not thin wrappers)
- **FR-011**: The application MUST trigger violations across at least 6 of the 8 core rule categories: x/crypto packages, TLS configuration, PQC inventory, JWT/signature patterns, weak algorithms, key strength, operational security, and Go version readiness
- **FR-012**: The application MUST include JWT or token-based authentication patterns that use quantum-vulnerable signature algorithms, triggering the pqc-jwt-signatures rules
- **FR-013**: The application MUST NOT duplicate the exact same anti-patterns already demonstrated in the existing order-notification-service; it should prioritize coverage of x/crypto packages and PQC patterns that are underrepresented in the existing example

### Key Entities

- **Cryptographic Operation**: A usage of a cryptographic algorithm (encryption, signing, hashing, key exchange) within the application, characterized by its algorithm, key size, and compliance status
- **Rule Violation**: A finding from Konveyor analysis mapping an application code location to a specific fips-pqc-rule, with severity, category, and remediation guidance
- **PQC Migration Item**: A quantum-vulnerable algorithm usage that requires planning for post-quantum replacement, mapped to the corresponding NIST FIPS standard

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Konveyor analysis of the application produces at least 40 distinct rule violations across at least 6 rule categories
- **SC-002**: At least 4 quantum-vulnerable algorithm families are identified with PQC=Migration-Required tags in the analysis output
- **SC-003**: At least 8 non-FIPS x/crypto package usages are detected, covering packages not demonstrated in the existing order-notification-service
- **SC-004**: 100% of violations in the analysis report include actionable remediation guidance pointing to FIPS-approved alternatives
- **SC-005**: The application covers at least 30% of the 112 rules in the fips-pqc-rules ruleset (i.e., triggers 34+ distinct rules)
- **SC-006**: A developer unfamiliar with the project can understand the application's purpose and identify the intentional violations within 15 minutes of reviewing the source code

## Assumptions

- Go 1.21 is an explicit requirement (FR-009), consistent with the existing examples and representing a pre-FIPS-native codebase that lacks Go 1.24+ features like native ML-KEM and GODEBUG fips140 mode
- The application is structured as a runnable microservice (HTTP/gRPC endpoints, wired services, inter-package calls) but won't connect to real databases, external APIs, or infrastructure — it demonstrates realistic code structure for static analysis
- The fips-pqc-rules ruleset in the sibling directory will be used as the analysis ruleset
- The application domain will be different from the existing order-notification-service to avoid redundancy (e.g., a document/file security service, secrets vault, or certificate management tool rather than an order notification service)
- JWT/token patterns will use common library conventions that the pqc-jwt-signatures rules can detect
- Comments and documentation in the source code will reference rule IDs for educational cross-referencing
