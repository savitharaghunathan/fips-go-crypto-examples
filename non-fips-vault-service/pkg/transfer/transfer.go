// Package transfer provides file transfer via SSH and PGP document
// import/export. It uses x/crypto/ssh and x/crypto/openpgp — both non-FIPS
// packages — to demonstrate Konveyor x/crypto rule detection.
package transfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"log"
	"net"

	"golang.org/x/crypto/openpgp"          // fips-go-crypto-00806: OpenPGP is not FIPS-approved
	"golang.org/x/crypto/openpgp/armor"    // fips-go-crypto-00806: OpenPGP armor is not FIPS-approved
	"golang.org/x/crypto/openpgp/packet"   // fips-go-crypto-00806: OpenPGP packet is not FIPS-approved
	"golang.org/x/crypto/ssh"              // fips-go-crypto-00807: SSH from x/crypto is not FIPS-approved
)

// TransferService manages document transfers via SSH and PGP protocols.
type TransferService struct {
	// SSH key pairs
	// fips-go-pqc-jwt-00500: SSH keys use quantum-vulnerable algorithms
	sshEdKey    ed25519.PrivateKey
	sshRSAKey   *rsa.PrivateKey
	sshSigner   ssh.Signer

	// PGP entity for encrypt/decrypt operations
	pgpEntity   *openpgp.Entity
}

// NewTransferService creates a new TransferService with generated SSH and PGP keys.
func NewTransferService() *TransferService {
	t := &TransferService{}

	// Generate Ed25519 SSH key
	// fips-go-pqc-jwt-00500: Ed25519 SSH keys are quantum-vulnerable
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("failed to generate Ed25519 SSH key: %v", err))
	}
	t.sshEdKey = edKey

	signer, err := ssh.NewSignerFromKey(edKey)
	if err != nil {
		panic(fmt.Sprintf("failed to create SSH signer: %v", err))
	}
	t.sshSigner = signer

	// Generate RSA SSH key
	// fips-go-pqc-00100: RSA is quantum-vulnerable
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("failed to generate RSA SSH key: %v", err))
	}
	t.sshRSAKey = rsaKey

	// Create PGP entity for OpenPGP operations
	// fips-go-crypto-00806: OpenPGP is not FIPS-approved
	pgpConfig := &packet.Config{
		DefaultHash: 0, // Use default (SHA-256)
	}
	entity, err := openpgp.NewEntity("Vault Service", "Document transfer", "vault@example.com", pgpConfig)
	if err != nil {
		panic(fmt.Sprintf("failed to create PGP entity: %v", err))
	}
	t.pgpEntity = entity

	return t
}

// TransferDocument orchestrates a document transfer using the specified method
// (ssh or pgp). For SSH, it connects to the remote host and sends the data.
// For PGP, it encrypts the data for later retrieval.
func (t *TransferService) TransferDocument(data []byte, method, host string) ([]byte, error) {
	switch method {
	case "ssh":
		client, err := t.ConnectSSH(host)
		if err != nil {
			return nil, fmt.Errorf("SSH connection failed: %w", err)
		}
		defer client.Close()

		if err := t.TransferFile(client, data); err != nil {
			return nil, fmt.Errorf("SSH transfer failed: %w", err)
		}
		return nil, nil

	case "pgp":
		encrypted, err := t.EncryptPGP(data)
		if err != nil {
			return nil, fmt.Errorf("PGP encryption failed: %w", err)
		}
		return encrypted, nil

	default:
		return nil, fmt.Errorf("unsupported transfer method: %s", method)
	}
}

// ConnectSSH establishes an SSH client connection to the specified host.
// fips-go-crypto-00807: SSH from x/crypto is not FIPS-approved.
// Uses InsecureIgnoreHostKey — intentionally insecure for demonstration.
func (t *TransferService) ConnectSSH(host string) (*ssh.Client, error) {
	config := &ssh.ClientConfig{
		User: "vault-transfer",
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(t.sshSigner),
		},
		// Intentionally insecure: accepts any host key without verification
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	// Attempt to connect (will fail in demo since no real SSH server exists,
	// but the x/crypto/ssh import triggers the rule)
	addr := net.JoinHostPort(host, "22")
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return nil, fmt.Errorf("SSH dial to %s failed: %w", addr, err)
	}

	return client, nil
}

// TransferFile sends data over an established SSH session.
// fips-go-crypto-00807: SSH session from x/crypto is not FIPS-approved.
func (t *TransferService) TransferFile(client *ssh.Client, data []byte) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create SSH session: %w", err)
	}
	defer session.Close()

	// Write data to the remote session's stdin
	session.Stdin = bytes.NewReader(data)

	if err := session.Run("cat > /tmp/vault-transfer.dat"); err != nil {
		return fmt.Errorf("SSH command failed: %w", err)
	}

	log.Printf("Transferred %d bytes via SSH", len(data))
	return nil
}

// EncryptPGP encrypts data using OpenPGP for the service's PGP entity.
// fips-go-crypto-00806: OpenPGP is not FIPS-approved.
func (t *TransferService) EncryptPGP(data []byte) ([]byte, error) {
	var buf bytes.Buffer

	// Create ASCII-armored writer
	armorWriter, err := armor.Encode(&buf, "PGP MESSAGE", nil)
	if err != nil {
		return nil, fmt.Errorf("armor encode failed: %w", err)
	}

	// Encrypt for our own entity (self-encrypt for storage/demo)
	encWriter, err := openpgp.Encrypt(armorWriter, []*openpgp.Entity{t.pgpEntity}, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("PGP encrypt failed: %w", err)
	}

	if _, err := encWriter.Write(data); err != nil {
		return nil, fmt.Errorf("PGP write failed: %w", err)
	}

	if err := encWriter.Close(); err != nil {
		return nil, fmt.Errorf("PGP close failed: %w", err)
	}
	if err := armorWriter.Close(); err != nil {
		return nil, fmt.Errorf("armor close failed: %w", err)
	}

	return buf.Bytes(), nil
}

// DecryptPGP decrypts OpenPGP-encrypted data using the service's private key.
// fips-go-crypto-00806: OpenPGP is not FIPS-approved.
func (t *TransferService) DecryptPGP(data []byte) ([]byte, error) {
	// Read armored PGP message
	block, err := armor.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("armor decode failed: %w", err)
	}

	// Decrypt using our entity's private key
	entityList := openpgp.EntityList{t.pgpEntity}
	md, err := openpgp.ReadMessage(block.Body, entityList, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("PGP read message failed: %w", err)
	}

	plaintext, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("PGP read body failed: %w", err)
	}

	return plaintext, nil
}

// GenerateSSHKey generates a new Ed25519 SSH private key in OpenSSH format.
// fips-go-crypto-00807: SSH key generation via x/crypto is not FIPS-approved.
// fips-go-pqc-jwt-00500: Ed25519 SSH keys are quantum-vulnerable.
func (t *TransferService) GenerateSSHKey() ([]byte, error) {
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate Ed25519 key: %w", err)
	}

	// Convert to SSH signer to validate key format
	signer, err := ssh.NewSignerFromKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create signer from key: %w", err)
	}

	// Return the public key in authorized_keys format
	pubKeyBytes := ssh.MarshalAuthorizedKey(signer.PublicKey())
	return pubKeyBytes, nil
}
