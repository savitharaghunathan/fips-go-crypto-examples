// Package vault provides an intentionally non-FIPS-compliant file encryption
// service for demonstration purposes. It uses weak, deprecated, and non-approved
// cryptographic algorithms and operational anti-patterns to serve as a baseline
// "before" example for FIPS 140-3 migration tooling.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"    // fips-go-weak-00100: DES is not approved under FIPS 140-3
	"crypto/md5"    // fips-go-weak-00200: MD5 is not approved under FIPS 140-3
	"crypto/rc4"    // fips-go-weak-00102: RC4 is not approved under FIPS 140-3
	"crypto/sha1"   // fips-go-weak-00201: SHA-1 is not approved for general use under FIPS 140-3
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/blowfish"            // fips-go-crypto-00200: Blowfish is not FIPS-approved
	"golang.org/x/crypto/cast5"               // fips-go-crypto-00202: CAST5 is not FIPS-approved
	"golang.org/x/crypto/chacha20"            // fips-go-crypto-00300: ChaCha20 is not FIPS-approved
	"golang.org/x/crypto/chacha20poly1305"    // fips-go-crypto-00400: ChaCha20-Poly1305 is not FIPS-approved
	"golang.org/x/crypto/hkdf"               // fips-go-crypto-00602: HKDF is not FIPS-approved (use SP 800-108 KDF)
	"golang.org/x/crypto/nacl/secretbox"      // fips-go-crypto-00802: NaCl secretbox is not FIPS-approved
	"golang.org/x/crypto/pbkdf2"              // fips-go-keysize-00500: PBKDF2 with insufficient iterations
	"golang.org/x/crypto/salsa20"             // fips-go-crypto-00301: Salsa20 is not FIPS-approved
	"golang.org/x/crypto/twofish"             // fips-go-crypto-00201: Twofish is not FIPS-approved
)

// fips-go-ops-00100: Hardcoded encryption key — operational anti-pattern.
// In production, keys must be fetched from a secure key management service.
var hardcodedKey = []byte("this-is-a-hardcoded-key-12345678") // 32 bytes for AES-256

// fips-go-ops-00101: Hardcoded IV/nonce — operational anti-pattern.
// IVs and nonces must be randomly generated per encryption operation.
var hardcodedIV = []byte("1234567890123456") // 16 bytes

// fips-go-ops-00300: Static salt — operational anti-pattern.
// Salts must be randomly generated per password hash.
var hardcodedSalt = []byte("static-salt-value")

// Document represents an encrypted document stored in the vault.
type Document struct {
	ID                  string
	OwnerID             string
	Name                string
	EncryptedContent    []byte
	EncryptionAlgorithm string
	Signature           []byte
	SignatureAlgorithm  string
	Checksum            string
	CreatedAt           time.Time
}

// VaultService provides file encryption, storage, and retrieval using various
// cryptographic algorithms. This implementation intentionally uses non-FIPS
// algorithms and insecure operational patterns for demonstration purposes.
type VaultService struct {
	mu       sync.RWMutex
	docs     map[string]*Document // keyed by document ID
	docKeys  map[string][]byte    // per-document encryption keys, keyed by document ID
	nextID   int
}

// NewVaultService creates a new VaultService with initialised in-memory stores.
func NewVaultService() *VaultService {
	return &VaultService{
		docs:    make(map[string]*Document),
		docKeys: make(map[string][]byte),
	}
}

// StoreDocument encrypts data with the specified algorithm, computes an MD5
// checksum, and stores the resulting document in the vault.
func (v *VaultService) StoreDocument(name string, data []byte, algo string) (*Document, error) {
	var encrypted []byte
	var err error

	switch algo {
	case "blowfish":
		encrypted, err = v.EncryptBlowfish(data)
	case "twofish":
		encrypted, err = v.EncryptTwofish(data)
	case "cast5":
		encrypted, err = v.EncryptCAST5(data)
	case "chacha20":
		encrypted, err = v.EncryptChaCha20(data)
	case "salsa20":
		encrypted, err = v.EncryptSalsa20(data)
	case "chacha20poly1305":
		encrypted, err = v.EncryptChaCha20Poly1305(data)
	case "nacl-secretbox":
		encrypted, err = v.EncryptNaClSecretbox(data)
	case "des":
		encrypted, err = v.EncryptDES(data)
	case "rc4":
		encrypted, err = v.EncryptRC4(data)
	case "aes-cbc":
		encrypted, err = v.EncryptAESCBC(data)
	case "aes-cfb":
		encrypted, err = v.EncryptAESCFB(data)
	default:
		return nil, fmt.Errorf("unsupported encryption algorithm: %s", algo)
	}
	if err != nil {
		return nil, fmt.Errorf("encryption failed: %w", err)
	}

	// fips-go-weak-00200: MD5 checksum — not collision-resistant
	checksum := v.HashFileMD5(data)

	v.mu.Lock()
	defer v.mu.Unlock()

	v.nextID++
	id := fmt.Sprintf("doc-%d", v.nextID)

	doc := &Document{
		ID:                  id,
		OwnerID:             "default-owner",
		Name:                name,
		EncryptedContent:    encrypted,
		EncryptionAlgorithm: algo,
		Checksum:            checksum,
		CreatedAt:           time.Now(),
	}

	v.docs[id] = doc

	// Store a copy of the hardcoded key as the document key.
	// fips-go-ops-00100: Reusing hardcoded key for every document.
	docKey := make([]byte, len(hardcodedKey))
	copy(docKey, hardcodedKey)
	v.docKeys[id] = docKey

	return doc, nil
}

// RetrieveDocument fetches a document by its ID from the in-memory store.
func (v *VaultService) RetrieveDocument(id string) (*Document, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	doc, ok := v.docs[id]
	if !ok {
		return nil, fmt.Errorf("document not found: %s", id)
	}
	return doc, nil
}

// EncryptBlowfish encrypts data using Blowfish in ECB-like single-block mode.
// fips-go-crypto-00200: Blowfish is not a FIPS-approved cipher.
// fips-go-ops-00100: Uses hardcoded key.
func (v *VaultService) EncryptBlowfish(data []byte) ([]byte, error) {
	c, err := blowfish.NewCipher(hardcodedKey[:16]) // Blowfish key up to 56 bytes; use 16
	if err != nil {
		return nil, fmt.Errorf("blowfish: %w", err)
	}

	// Blowfish block size is 8 bytes. Pad to block size boundary.
	blockSize := blowfish.BlockSize // 8
	padded := pkcs7Pad(data, blockSize)

	encrypted := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		c.Encrypt(encrypted[i:i+blockSize], padded[i:i+blockSize])
	}
	return encrypted, nil
}

// EncryptTwofish encrypts data using Twofish in ECB-like single-block mode.
// fips-go-crypto-00201: Twofish is not a FIPS-approved cipher.
// fips-go-ops-00100: Uses hardcoded key.
func (v *VaultService) EncryptTwofish(data []byte) ([]byte, error) {
	c, err := twofish.NewCipher(hardcodedKey) // 32-byte key for Twofish-256
	if err != nil {
		return nil, fmt.Errorf("twofish: %w", err)
	}

	// Twofish block size is 16 bytes.
	blockSize := twofish.BlockSize // 16
	padded := pkcs7Pad(data, blockSize)

	encrypted := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		c.Encrypt(encrypted[i:i+blockSize], padded[i:i+blockSize])
	}
	return encrypted, nil
}

// EncryptCAST5 encrypts data using CAST5 in ECB-like single-block mode.
// fips-go-crypto-00202: CAST5 is not a FIPS-approved cipher.
// fips-go-ops-00100: Uses hardcoded key.
func (v *VaultService) EncryptCAST5(data []byte) ([]byte, error) {
	c, err := cast5.NewCipher(hardcodedKey[:16]) // CAST5 key is 5-16 bytes
	if err != nil {
		return nil, fmt.Errorf("cast5: %w", err)
	}

	// CAST5 block size is 8 bytes.
	blockSize := cast5.BlockSize // 8
	padded := pkcs7Pad(data, blockSize)

	encrypted := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		c.Encrypt(encrypted[i:i+blockSize], padded[i:i+blockSize])
	}
	return encrypted, nil
}

// EncryptChaCha20 encrypts data using ChaCha20 (unauthenticated stream cipher).
// fips-go-crypto-00300: ChaCha20 is not a FIPS-approved cipher.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded nonce.
func (v *VaultService) EncryptChaCha20(data []byte) ([]byte, error) {
	// ChaCha20 standard nonce is 12 bytes.
	// fips-go-ops-00101: Hardcoded nonce
	nonce := hardcodedIV[:12]

	c, err := chacha20.NewUnauthenticatedCipher(hardcodedKey, nonce)
	if err != nil {
		return nil, fmt.Errorf("chacha20: %w", err)
	}

	encrypted := make([]byte, len(data))
	c.XORKeyStream(encrypted, data)
	return encrypted, nil
}

// EncryptSalsa20 encrypts data using Salsa20 (unauthenticated stream cipher).
// fips-go-crypto-00301: Salsa20 is not a FIPS-approved cipher.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded nonce.
func (v *VaultService) EncryptSalsa20(data []byte) ([]byte, error) {
	// Salsa20 requires a *[32]byte key and an 8-byte nonce.
	var key [32]byte
	copy(key[:], hardcodedKey) // fips-go-ops-00100: hardcoded key

	// fips-go-ops-00101: Hardcoded nonce (8 bytes for Salsa20)
	var nonce [8]byte
	copy(nonce[:], hardcodedIV[:8])

	encrypted := make([]byte, len(data))
	copy(encrypted, data)
	salsa20.XORKeyStream(encrypted, encrypted, nonce[:], &key)
	return encrypted, nil
}

// EncryptChaCha20Poly1305 encrypts data using ChaCha20-Poly1305 AEAD.
// fips-go-crypto-00400: ChaCha20-Poly1305 is not a FIPS-approved AEAD.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded nonce (nonce reuse).
func (v *VaultService) EncryptChaCha20Poly1305(data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(hardcodedKey) // 32-byte key
	if err != nil {
		return nil, fmt.Errorf("chacha20poly1305: %w", err)
	}

	// fips-go-ops-00101: Hardcoded nonce — chacha20poly1305 nonce is 12 bytes
	nonce := hardcodedIV[:chacha20poly1305.NonceSize]

	encrypted := aead.Seal(nil, nonce, data, nil)
	return encrypted, nil
}

// EncryptNaClSecretbox encrypts data using NaCl secretbox (XSalsa20 + Poly1305).
// fips-go-crypto-00802: NaCl secretbox is not a FIPS-approved construction.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded nonce.
func (v *VaultService) EncryptNaClSecretbox(data []byte) ([]byte, error) {
	// NaCl secretbox requires a *[32]byte key and *[24]byte nonce.
	var key [32]byte
	copy(key[:], hardcodedKey) // fips-go-ops-00100: hardcoded key

	// fips-go-ops-00101: Hardcoded nonce (24 bytes for secretbox)
	var nonce [24]byte
	copy(nonce[:], []byte("static-nonce-for-secretbox!")) // 24 bytes padded

	encrypted := secretbox.Seal(nil, data, &nonce, &key)
	return encrypted, nil
}

// EncryptDES encrypts data using DES in ECB-like single-block mode.
// fips-go-weak-00100: DES provides only 56-bit key strength — far below FIPS minimums.
// fips-go-ops-00100: Uses hardcoded key.
func (v *VaultService) EncryptDES(data []byte) ([]byte, error) {
	// DES requires an 8-byte key.
	desKey := hardcodedKey[:8] // fips-go-ops-00100: hardcoded key
	c, err := des.NewCipher(desKey)
	if err != nil {
		return nil, fmt.Errorf("des: %w", err)
	}

	// DES block size is 8 bytes.
	blockSize := des.BlockSize // 8
	padded := pkcs7Pad(data, blockSize)

	encrypted := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		c.Encrypt(encrypted[i:i+blockSize], padded[i:i+blockSize])
	}
	return encrypted, nil
}

// EncryptRC4 encrypts data using RC4 stream cipher.
// fips-go-weak-00102: RC4 has known biases and is not FIPS-approved.
// fips-go-ops-00100: Uses hardcoded key.
func (v *VaultService) EncryptRC4(data []byte) ([]byte, error) {
	c, err := rc4.NewCipher(hardcodedKey[:16]) // fips-go-ops-00100: hardcoded key
	if err != nil {
		return nil, fmt.Errorf("rc4: %w", err)
	}

	encrypted := make([]byte, len(data))
	c.XORKeyStream(encrypted, data)
	return encrypted, nil
}

// EncryptAESCBC encrypts data using AES in CBC mode with PKCS7 padding.
// fips-go-weak-00301: CBC mode is vulnerable to padding oracle attacks and is
// discouraged in favour of authenticated encryption (AES-GCM).
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded IV.
func (v *VaultService) EncryptAESCBC(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(hardcodedKey) // 32-byte key => AES-256
	if err != nil {
		return nil, fmt.Errorf("aes-cbc: %w", err)
	}

	padded := pkcs7Pad(data, aes.BlockSize)

	encrypted := make([]byte, len(padded))
	// fips-go-weak-00301: cipher.NewCBCEncrypter — CBC mode
	// fips-go-ops-00101: hardcoded IV
	mode := cipher.NewCBCEncrypter(block, hardcodedIV)
	mode.CryptBlocks(encrypted, padded)
	return encrypted, nil
}

// EncryptAESCFB encrypts data using AES in CFB mode.
// fips-go-weak-00302: CFB mode does not provide authentication and is
// discouraged in favour of authenticated encryption.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded IV.
func (v *VaultService) EncryptAESCFB(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(hardcodedKey) // 32-byte key => AES-256
	if err != nil {
		return nil, fmt.Errorf("aes-cfb: %w", err)
	}

	encrypted := make([]byte, len(data))
	// fips-go-weak-00302: cipher.NewCFBEncrypter — CFB mode
	// fips-go-ops-00101: hardcoded IV
	stream := cipher.NewCFBEncrypter(block, hardcodedIV)
	stream.XORKeyStream(encrypted, data)
	return encrypted, nil
}

// HashFileMD5 computes an MD5 digest of the given data and returns the hex string.
// fips-go-weak-00200: MD5 is cryptographically broken and must not be used for
// integrity verification under FIPS 140-3.
func (v *VaultService) HashFileMD5(data []byte) string {
	h := md5.Sum(data)
	return hex.EncodeToString(h[:])
}

// HashFileSHA1 computes a SHA-1 digest of the given data and returns the hex string.
// fips-go-weak-00201: SHA-1 is deprecated for digital signatures and integrity
// under FIPS 140-3 (NIST SP 800-131A Rev. 2).
func (v *VaultService) HashFileSHA1(data []byte) string {
	h := sha1.Sum(data)
	return hex.EncodeToString(h[:])
}

// DeriveKeyHKDF derives a 32-byte key from a secret and salt using HKDF with SHA-256.
// fips-go-crypto-00602: HKDF (RFC 5869) is not a NIST-approved KDF; use
// SP 800-108 (KBKDF) or SP 800-56C instead.
func (v *VaultService) DeriveKeyHKDF(secret, salt []byte) []byte {
	reader := hkdf.New(sha256.New, secret, salt, []byte("vault-hkdf-info"))
	key := make([]byte, 32)
	_, _ = reader.Read(key)
	return key
}

// DeriveKeyPBKDF2 derives a 32-byte key from a password using PBKDF2 with SHA-256.
// fips-go-keysize-00500: Only 1000 iterations — NIST SP 800-132 recommends at
// least 10 000 and OWASP recommends 600 000+ for PBKDF2-SHA256.
// fips-go-ops-00300: Uses a static/hardcoded salt.
func (v *VaultService) DeriveKeyPBKDF2(password string) []byte {
	// fips-go-keysize-00500: 1000 iterations is far too few
	// fips-go-ops-00300: hardcoded salt
	return pbkdf2.Key([]byte(password), hardcodedSalt, 1000, 32, sha256.New)
}

// GetDocumentKey returns the encryption key associated with a document ID.
// This is used by the sharing package to re-encrypt for recipients.
func (v *VaultService) GetDocumentKey(docID string) []byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.docKeys[docID]
}

// demonstrateGCMNonceReuse is an internal helper that shows AES-GCM nonce reuse.
// fips-go-ops-00400: GCM nonce reuse — reusing a nonce with the same key under
// GCM completely breaks authenticity and leaks plaintext via XOR of ciphertexts.
// fips-go-ops-00100: Uses hardcoded key.
// fips-go-ops-00101: Uses hardcoded nonce.
func (v *VaultService) demonstrateGCMNonceReuse(data1, data2 []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(hardcodedKey)
	if err != nil {
		return nil, nil, fmt.Errorf("aes-gcm: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("aes-gcm: %w", err)
	}

	// fips-go-ops-00400: Fixed nonce reused for multiple encryptions — catastrophic
	// under GCM. Each Seal call MUST use a unique nonce.
	// fips-go-ops-00101: Hardcoded nonce
	fixedNonce := hardcodedIV[:gcm.NonceSize()] // 12 bytes

	// Encrypting two different plaintexts with the SAME nonce and key.
	ct1 := gcm.Seal(nil, fixedNonce, data1, nil)
	ct2 := gcm.Seal(nil, fixedNonce, data2, nil)

	return ct1, ct2, nil
}

// pkcs7Pad pads data to a multiple of blockSize using PKCS#7.
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	pad := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, pad...)
}
