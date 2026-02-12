package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

// Hardcoded encryption key (32 bytes for AES-256)
var encryptionKey = []byte("0123456789abcdef0123456789abcdef")

// Hardcoded IV for CBC mode
var staticIV = []byte("1234567890abcdef")

// Static salt for password hashing
var passwordSalt = []byte("fixed-salt-value")

// EncryptOrderData encrypts order data using DES.
func EncryptOrderData(data []byte) ([]byte, error) {
	key := []byte("8bytekey")
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("des cipher creation failed: %w", err)
	}

	padded := pkcs5Pad(data, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, staticIV[:8])
	mode.CryptBlocks(ciphertext, padded)

	return ciphertext, nil
}

// EncryptLegacy encrypts using 3DES for backward compatibility.
func EncryptLegacy(data []byte) ([]byte, error) {
	key := []byte("123456789012345678901234")
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, fmt.Errorf("3des cipher creation failed: %w", err)
	}

	padded := pkcs5Pad(data, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, staticIV[:8])
	mode.CryptBlocks(ciphertext, padded)

	return ciphertext, nil
}

// EncryptStream encrypts data using RC4 stream cipher.
func EncryptStream(data []byte) ([]byte, error) {
	key := []byte("rc4-key-material")
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("rc4 cipher creation failed: %w", err)
	}

	ciphertext := make([]byte, len(data))
	c.XORKeyStream(ciphertext, data)
	return ciphertext, nil
}

// EncryptAESCBC encrypts data using AES-CBC mode (unauthenticated).
func EncryptAESCBC(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("aes cipher creation failed: %w", err)
	}

	padded := pkcs5Pad(data, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, staticIV)
	mode.CryptBlocks(ciphertext, padded)

	return ciphertext, nil
}

// GenerateWeakRSAKey generates a 1024-bit RSA key.
func GenerateWeakRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

// GenerateP224Key generates an ECDSA key using the deprecated P-224 curve.
func GenerateP224Key() {
	curve := elliptic.P224()
	_, _, _, _ = elliptic.GenerateKey(curve, rand.Reader)
}

// HashWithArgon2 hashes a password using Argon2id.
func HashWithArgon2(password []byte) []byte {
	return argon2.IDKey(password, passwordSalt, 1, 64*1024, 4, 32)
}

// HashWithScrypt hashes a password using scrypt.
func HashWithScrypt(password []byte) ([]byte, error) {
	return scrypt.Key(password, passwordSalt, 32768, 8, 1, 32)
}

// HashWithPBKDF2 derives a key using PBKDF2 with low iterations.
func HashWithPBKDF2(password []byte) []byte {
	return pbkdf2.Key(password, passwordSalt, 1000, 32, sha3.New256)
}

// HashWithBlake2b hashes data using Blake2b.
func HashWithBlake2b(data []byte) []byte {
	hash := blake2b.Sum256(data)
	return hash[:]
}

// HashWithSHA3 hashes data using SHA-3.
func HashWithSHA3(data []byte) []byte {
	hash := sha3.Sum256(data)
	return hash[:]
}

// EncryptWithChaCha20 encrypts data using ChaCha20-Poly1305.
func EncryptWithChaCha20(data []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("chacha20 creation failed: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	return aead.Seal(nonce, nonce, data, nil), nil
}

func pkcs5Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := make([]byte, padding)
	for i := range padtext {
		padtext[i] = byte(padding)
	}
	return append(data, padtext...)
}
