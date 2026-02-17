// Package sharing provides peer-to-peer document sharing via key exchange.
// It uses quantum-vulnerable key exchange algorithms (Curve25519, ECDH) and
// non-FIPS-approved authenticated encryption (NaCl box, NaCl auth, Poly1305)
// to demonstrate Konveyor PQC inventory detection.
package sharing

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"      // fips-go-crypto-00500: Curve25519 is not FIPS-approved
	"golang.org/x/crypto/nacl/auth"       // fips-go-crypto-00804: NaCl auth is not FIPS-approved
	"golang.org/x/crypto/nacl/box"        // fips-go-crypto-00801: NaCl box is not FIPS-approved
	"golang.org/x/crypto/poly1305"        // fips-go-crypto-00401: Poly1305 is not FIPS-approved

	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/vault"
)

// SharedAccess represents a document sharing record between users.
type SharedAccess struct {
	ID          string
	DocumentID  string
	OwnerID     string
	RecipientID string
	SharedKey   []byte // re-encrypted document key for recipient
	CreatedAt   time.Time
}

// SharingService manages document sharing with key exchange operations.
// fips-go-pqc-00102: Uses ECDH key exchange — quantum-vulnerable, needs PQC migration.
type SharingService struct {
	vault          *vault.VaultService
	shares         map[string]*SharedAccess
	mu             sync.RWMutex

	// Curve25519 key pair for NaCl box operations
	// fips-go-crypto-00500: Curve25519 is not FIPS-approved
	curve25519Priv [32]byte
	curve25519Pub  [32]byte

	// ECDH P-256 key pair
	// fips-go-pqc-00102: ECDH is quantum-vulnerable
	ecdhPriv *ecdh.PrivateKey
	ecdhPub  *ecdh.PublicKey

	// NaCl box key pair
	// fips-go-crypto-00801: NaCl box is not FIPS-approved
	naclPriv *[32]byte
	naclPub  *[32]byte
}

// NewSharingService creates a new SharingService wired to the vault for
// document key retrieval.
func NewSharingService(vaultSvc *vault.VaultService) *SharingService {
	s := &SharingService{
		vault:  vaultSvc,
		shares: make(map[string]*SharedAccess),
	}

	// Generate Curve25519 key pair
	// fips-go-crypto-00500: Curve25519 is quantum-vulnerable (use ML-KEM)
	_, err := rand.Read(s.curve25519Priv[:])
	if err != nil {
		panic(fmt.Sprintf("failed to generate Curve25519 private key: %v", err))
	}
	curve25519.ScalarBaseMult(&s.curve25519Pub, &s.curve25519Priv)

	// Generate NaCl box key pair
	// fips-go-crypto-00801: NaCl box uses Curve25519 + XSalsa20 + Poly1305 — not FIPS-approved
	naclPub, naclPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate NaCl box keys: %v", err))
	}
	s.naclPub = naclPub
	s.naclPriv = naclPriv

	// Generate ECDH P-256 key pair
	// fips-go-pqc-00102: ECDH P-256 is quantum-vulnerable
	ecdhPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate ECDH key: %v", err))
	}
	s.ecdhPriv = ecdhPriv
	s.ecdhPub = ecdhPriv.PublicKey()

	return s
}

// ShareDocument orchestrates document sharing between users. It retrieves the
// document's encryption key from the vault, performs a key exchange with the
// recipient, and re-encrypts the key for the recipient using NaCl box.
func (s *SharingService) ShareDocument(docID, recipientID string) (*SharedAccess, error) {
	// Get the document's encryption key from vault
	docKey := s.vault.GetDocumentKey(docID)
	if docKey == nil {
		return nil, fmt.Errorf("document key not found for %s", docID)
	}

	// Re-encrypt the document key for the recipient using NaCl box
	// In a real system the recipient's public key would come from a key server;
	// here we use our own public key for demonstration purposes.
	encrypted, err := s.EncryptForPeer(docKey, s.naclPub[:])
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key for peer: %w", err)
	}

	// Authenticate the sharing message
	mac := s.AuthenticateMessage(encrypted)

	share := &SharedAccess{
		ID:          fmt.Sprintf("share-%s-%s", docID, recipientID),
		DocumentID:  docID,
		OwnerID:     "owner",
		RecipientID: recipientID,
		SharedKey:   append(encrypted, mac...),
		CreatedAt:   time.Now(),
	}

	s.mu.Lock()
	s.shares[share.ID] = share
	s.mu.Unlock()

	return share, nil
}

// ExchangeKeyCurve25519 performs a Curve25519 Diffie-Hellman key exchange
// with a peer's public key to derive a shared secret.
// fips-go-crypto-00500: Curve25519 is not FIPS-approved.
// fips-go-pqc-00102: ECDH (Curve25519) is quantum-vulnerable.
func (s *SharingService) ExchangeKeyCurve25519(peerPublic []byte) ([]byte, error) {
	if len(peerPublic) != 32 {
		return nil, fmt.Errorf("invalid Curve25519 public key length: %d", len(peerPublic))
	}

	var peerPub [32]byte
	copy(peerPub[:], peerPublic)

	// Perform scalar multiplication to derive shared secret
	var sharedSecret [32]byte
	curve25519.ScalarMult(&sharedSecret, &s.curve25519Priv, &peerPub)

	return sharedSecret[:], nil
}

// ExchangeKeyECDH performs an ECDH P-256 key exchange with a peer's public key.
// fips-go-pqc-00102: ECDH is quantum-vulnerable — consider ML-KEM hybrid.
func (s *SharingService) ExchangeKeyECDH(peerPublic []byte) ([]byte, error) {
	peerKey, err := ecdh.P256().NewPublicKey(peerPublic)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDH peer public key: %w", err)
	}

	sharedSecret, err := s.ecdhPriv.ECDH(peerKey)
	if err != nil {
		return nil, fmt.Errorf("ECDH key exchange failed: %w", err)
	}

	return sharedSecret, nil
}

// EncryptForPeer encrypts data using NaCl box (Curve25519 + XSalsa20-Poly1305).
// fips-go-crypto-00801: NaCl box is not FIPS-approved.
func (s *SharingService) EncryptForPeer(data, peerPublic []byte) ([]byte, error) {
	if len(peerPublic) != 32 {
		return nil, fmt.Errorf("invalid NaCl public key length: %d", len(peerPublic))
	}

	var peerPub [32]byte
	copy(peerPub[:], peerPublic)

	// Generate a random nonce
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt using NaCl box (Curve25519 key exchange + XSalsa20-Poly1305 AEAD)
	encrypted := box.Seal(nonce[:], data, &nonce, &peerPub, s.naclPriv)
	return encrypted, nil
}

// AuthenticateMessage computes a NaCl auth MAC (HMAC-SHA-512-256) over the data.
// fips-go-crypto-00804: NaCl auth is not FIPS-approved.
func (s *SharingService) AuthenticateMessage(data []byte) []byte {
	// fips-go-ops-00100: Using a hardcoded key for demonstration
	var key [32]byte
	copy(key[:], []byte("sharing-auth-key-not-for-prod!!!"))

	mac := auth.Sum(data, &key)
	return mac[:]
}

// ComputeMAC computes a Poly1305 one-time MAC over the data.
// fips-go-crypto-00401: Poly1305 is not FIPS-approved.
func (s *SharingService) ComputeMAC(data []byte) []byte {
	// fips-go-ops-00100: Using a hardcoded key for demonstration
	var key [32]byte
	copy(key[:], []byte("poly1305-key-not-for-prod!!!!!!"))

	var mac [16]byte
	poly1305.Sum(&mac, data, &key)
	return mac[:]
}
