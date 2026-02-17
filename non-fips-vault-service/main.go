// Package main initializes the Document Vault Service and starts the HTTPS
// server. It wires together all five service layers (auth, vault, signing,
// sharing, transfer) and runs a demo lifecycle flow on startup.
//
// This application intentionally uses non-FIPS-compliant cryptographic
// configurations to demonstrate Konveyor rule detection capabilities.
package main

import (
	"log"

	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/auth"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/server"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/sharing"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/signing"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/transfer"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/vault"
)

func main() {
	// Initialize service layer with inter-service dependencies
	authSvc := auth.NewAuthService()
	vaultSvc := vault.NewVaultService()
	signingSvc := signing.NewSigningService()
	sharingSvc := sharing.NewSharingService(vaultSvc) // sharing calls vault for doc keys
	transferSvc := transfer.NewTransferService()

	// Run demo lifecycle flow to exercise the full document pipeline
	runDemoFlow(authSvc, vaultSvc, signingSvc, sharingSvc, transferSvc)

	// Wire services into HTTP server
	srv := server.NewServer(authSvc, vaultSvc, signingSvc, sharingSvc, transferSvc)

	// Start gRPC server in background (insecure, no TLS)
	go func() {
		if err := srv.StartGRPCServer(":9090"); err != nil {
			log.Printf("gRPC server error: %v", err)
		}
	}()

	// Start HTTPS server with intentionally insecure TLS configuration
	log.Println("Document Vault Service starting...")
	log.Println("  HTTPS: :8443 (insecure TLS config)")
	log.Println("  gRPC:  :9090 (no TLS)")
	if err := srv.ListenAndServeTLS("server.crt", "server.key"); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// runDemoFlow exercises the full document lifecycle on startup:
// register -> authenticate -> upload+encrypt -> sign -> share -> transfer
//
// This demonstrates how all 5 service packages are wired together with
// visible inter-service dependencies. Each step logs the operation and
// the cryptographic algorithms used.
func runDemoFlow(
	authSvc *auth.AuthService,
	vaultSvc *vault.VaultService,
	signingSvc *signing.SigningService,
	sharingSvc *sharing.SharingService,
	transferSvc *transfer.TransferService,
) {
	log.Println("=== Document Vault Demo Lifecycle Flow ===")

	// Step 1: Register a user (bcrypt password hashing)
	log.Println("[1/6] Registering demo user...")
	user, err := authSvc.RegisterUser("demo@example.com", "insecure-password-123")
	if err != nil {
		log.Printf("  Registration failed: %v", err)
		return
	}
	log.Printf("  User registered: %s (ID: %s)", user.Email, user.ID)

	// Step 2: Authenticate and get JWT token (RS256 signing)
	log.Println("[2/6] Authenticating demo user...")
	token, err := authSvc.Authenticate("demo@example.com", "insecure-password-123")
	if err != nil {
		log.Printf("  Authentication failed: %v", err)
		return
	}
	log.Printf("  JWT token issued (RS256): %s...", token[:40])

	// Also create tokens with other algorithms to trigger PQC JWT rules
	if ps256Token, err := authSvc.CreateTokenPS256(user.ID, "admin"); err == nil {
		log.Printf("  PS256 token: %s...", ps256Token[:40])
	}
	if es256Token, err := authSvc.CreateTokenES256(user.ID, "admin"); err == nil {
		log.Printf("  ES256 token: %s...", es256Token[:40])
	}
	if eddsaToken, err := authSvc.CreateTokenEdDSA(user.ID, "admin"); err == nil {
		log.Printf("  EdDSA token: %s...", eddsaToken[:40])
	}
	if hs256Token, err := authSvc.CreateTokenHS256(user.ID, "admin"); err == nil {
		log.Printf("  HS256 token: %s...", hs256Token[:40])
	}

	// Step 3: Upload and encrypt a document (Blowfish default)
	log.Println("[3/6] Uploading and encrypting document...")
	docContent := []byte("This is a confidential document for the vault demo lifecycle.")
	doc, err := vaultSvc.StoreDocument("demo-contract.pdf", docContent, "blowfish")
	if err != nil {
		log.Printf("  Upload failed: %v", err)
		return
	}
	log.Printf("  Document stored: %s (algo: %s, checksum: %s)", doc.ID, doc.EncryptionAlgorithm, doc.Checksum)

	// Demonstrate other encryption algorithms
	for _, algo := range []string{"twofish", "cast5", "chacha20", "des", "rc4", "aes-cbc"} {
		if _, err := vaultSvc.StoreDocument("demo-"+algo+".dat", docContent, algo); err != nil {
			log.Printf("  %s encryption failed: %v", algo, err)
		} else {
			log.Printf("  Additional encryption: %s", algo)
		}
	}

	// Step 4: Sign the document (RSA, then ECDSA, Ed25519, DSA)
	log.Println("[4/6] Signing document with multiple algorithms...")
	signed, err := signingSvc.SignDocument(doc.EncryptedContent, "rsa")
	if err != nil {
		log.Printf("  RSA signing failed: %v", err)
		return
	}
	log.Printf("  RSA signature: %d bytes", len(signed.Signature))

	for _, algo := range []string{"rsa-pss", "ecdsa", "ed25519", "dsa", "nacl"} {
		if s, err := signingSvc.SignDocument(doc.EncryptedContent, algo); err == nil {
			log.Printf("  %s signature: %d bytes", s.Algorithm, len(s.Signature))
		}
	}

	// Step 5: Share document with a peer (Curve25519 key exchange + NaCl box)
	log.Println("[5/6] Sharing document with peer...")
	shared, err := sharingSvc.ShareDocument(doc.ID, "peer@example.com")
	if err != nil {
		log.Printf("  Sharing failed: %v", err)
	} else {
		log.Printf("  Shared: %s -> %s (key size: %d bytes)", shared.DocumentID, shared.RecipientID, len(shared.SharedKey))
	}

	// Step 6: Transfer document via PGP
	log.Println("[6/6] Transferring document via PGP encryption...")
	pgpData, err := transferSvc.TransferDocument(doc.EncryptedContent, "pgp", "")
	if err != nil {
		log.Printf("  PGP transfer failed: %v", err)
	} else {
		log.Printf("  PGP encrypted: %d bytes", len(pgpData))
	}

	// Generate SSH key to demonstrate SSH key generation
	sshPubKey, err := transferSvc.GenerateSSHKey()
	if err != nil {
		log.Printf("  SSH key generation failed: %v", err)
	} else {
		log.Printf("  SSH public key: %s", string(sshPubKey[:60]))
	}

	log.Println("=== Demo Lifecycle Complete ===")
	log.Println()
}
