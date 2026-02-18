package main

import (
	"log"

	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/auth"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/crypto"
)

func main() {
	log.Println("=== Non-FIPS Vault Service Demo ===")
	log.Println()

	authSvc := auth.NewAuthService()

	user, err := authSvc.RegisterUser("demo@example.com", "insecure-password-123")
	if err != nil {
		log.Fatalf("Registration failed: %v", err)
	}
	log.Printf("User registered: %s (ID: %s)", user.Email, user.ID)

	token, err := authSvc.Authenticate("demo@example.com", "insecure-password-123")
	if err != nil {
		log.Fatalf("Authentication failed: %v", err)
	}
	log.Printf("JWT token (RS256): %s...", token[:min(40, len(token))])

	sampleData := []byte("sample data for signing")

	ecSig, err := authSvc.SignECDSA(sampleData)
	if err != nil {
		log.Fatalf("ECDSA signing failed: %v", err)
	}
	log.Printf("ECDSA signature: %d bytes", len(ecSig))

	edSig := authSvc.SignEd25519(sampleData)
	log.Printf("Ed25519 signature: %d bytes", len(edSig))

	log.Println()

	chachaKey := make([]byte, 32)
	chachaCt, err := crypto.EncryptChaCha20Poly1305(chachaKey, sampleData)
	if err != nil {
		log.Fatalf("ChaCha20-Poly1305 failed: %v", err)
	}
	log.Printf("ChaCha20-Poly1305 ciphertext: %d bytes", len(chachaCt))

	pub, priv, err := crypto.GenerateNaClBoxKeyPair()
	if err != nil {
		log.Fatalf("NaCl key generation failed: %v", err)
	}
	naclCt, err := crypto.EncryptNaClBox(sampleData, pub, priv)
	if err != nil {
		log.Fatalf("NaCl box failed: %v", err)
	}
	log.Printf("NaCl box ciphertext: %d bytes", len(naclCt))

	hash, err := crypto.HashBlake2b(sampleData)
	if err != nil {
		log.Fatalf("BLAKE2b failed: %v", err)
	}
	log.Printf("BLAKE2b-256 hash: %x", hash)

	salt := make([]byte, 16)
	derivedKey := crypto.DeriveKeyArgon2([]byte("password"), salt)
	log.Printf("Argon2id derived key: %d bytes", len(derivedKey))

	peerPub := make([]byte, 32)
	peerPub[0] = 9
	pubKey, shared, err := crypto.KeyExchangeCurve25519(peerPub)
	if err != nil {
		log.Fatalf("Curve25519 failed: %v", err)
	}
	log.Printf("Curve25519 public key: %d bytes, shared secret: %d bytes", len(pubKey), len(shared))

	desKey := []byte("8byteky!")
	desCt, err := crypto.EncryptDES(desKey, sampleData)
	if err != nil {
		log.Fatalf("DES failed: %v", err)
	}
	log.Printf("DES ciphertext: %d bytes", len(desCt))

	ecdhPub, ecdhShared, err := crypto.KeyExchangeECDH()
	if err != nil {
		log.Fatalf("ECDH failed: %v", err)
	}
	log.Printf("ECDH public key: %d bytes, shared secret: %d bytes", len(ecdhPub), len(ecdhShared))

	log.Println()
	log.Println("=== Demo Complete ===")
}
