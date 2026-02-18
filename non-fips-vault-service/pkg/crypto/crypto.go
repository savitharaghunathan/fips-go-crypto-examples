package crypto

import (
	"crypto/des"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func EncryptChaCha20Poly1305(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("chacha20poly1305: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce generation: %w", err)
	}

	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func EncryptNaClBox(plaintext []byte, peerPub, privKey *[32]byte) ([]byte, error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("nonce generation: %w", err)
	}

	encrypted := box.Seal(nonce[:], plaintext, &nonce, peerPub, privKey)
	return encrypted, nil
}

func GenerateNaClBoxKeyPair() (pub, priv *[32]byte, err error) {
	pub, priv, err = box.GenerateKey(rand.Reader)
	return
}

func HashBlake2b(data []byte) ([]byte, error) {
	h, err := blake2b.New256(nil)
	if err != nil {
		return nil, fmt.Errorf("blake2b: %w", err)
	}
	h.Write(data)
	return h.Sum(nil), nil
}

func DeriveKeyArgon2(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 1, 64*1024, 4, 32)
}

func KeyExchangeCurve25519(peerPublic []byte) ([]byte, []byte, error) {
	privKey := make([]byte, 32)
	if _, err := rand.Read(privKey); err != nil {
		return nil, nil, fmt.Errorf("key generation: %w", err)
	}

	pubKey, err := curve25519.X25519(privKey, curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("curve25519 public key: %w", err)
	}

	shared, err := curve25519.X25519(privKey, peerPublic)
	if err != nil {
		return nil, nil, fmt.Errorf("curve25519 shared secret: %w", err)
	}

	return pubKey, shared, nil
}

func EncryptDES(key, plaintext []byte) ([]byte, error) {
	block, err := des.NewCipher(key[:8])
	if err != nil {
		return nil, fmt.Errorf("des: %w", err)
	}

	blockSize := des.BlockSize
	padding := blockSize - (len(plaintext) % blockSize)
	padded := make([]byte, len(plaintext)+padding)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padding)
	}

	encrypted := make([]byte, len(padded))
	for i := 0; i < len(padded); i += blockSize {
		block.Encrypt(encrypted[i:i+blockSize], padded[i:i+blockSize])
	}
	return encrypted, nil
}

func KeyExchangeECDH() ([]byte, []byte, error) {
	curve := ecdh.P256()

	privKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ECDH key generation: %w", err)
	}

	peerPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ECDH peer key generation: %w", err)
	}

	shared, err := privKey.ECDH(peerPriv.PublicKey())
	if err != nil {
		return nil, nil, fmt.Errorf("ECDH shared secret: %w", err)
	}

	return privKey.PublicKey().Bytes(), shared, nil
}
