// Package server provides an HTTP server with intentionally insecure TLS
// configurations for the document vault service. It wires together auth,
// vault, signing, sharing, and transfer services via route handlers and
// JWT middleware.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"

	"google.golang.org/grpc"             // fips-go-pqc-exp-00300: gRPC with insecure credentials
	"google.golang.org/grpc/credentials/insecure"

	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/auth"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/sharing"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/signing"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/transfer"
	"github.com/konveyor/fips-go-crypto-examples/non-fips-vault-service/pkg/vault"
)

// Server is the HTTP server that routes requests to service handlers.
type Server struct {
	auth     *auth.AuthService
	vault    *vault.VaultService
	signing  *signing.SigningService
	sharing  *sharing.SharingService
	transfer *transfer.TransferService
	mux      *http.ServeMux
}

// NewServer creates a new Server wired to the given services and registers
// all HTTP routes.
func NewServer(authSvc *auth.AuthService, vaultSvc *vault.VaultService,
	signingSvc *signing.SigningService, sharingSvc *sharing.SharingService,
	transferSvc *transfer.TransferService) *Server {

	s := &Server{
		auth:     authSvc,
		vault:    vaultSvc,
		signing:  signingSvc,
		sharing:  sharingSvc,
		transfer: transferSvc,
		mux:      http.NewServeMux(),
	}

	// Public routes
	s.mux.HandleFunc("/api/register", s.RegisterHandler)
	s.mux.HandleFunc("/api/login", s.LoginHandler)
	s.mux.HandleFunc("/health", s.HealthHandler)

	// Protected routes (JWT auth middleware)
	s.mux.Handle("/api/documents", authSvc.AuthMiddleware(http.HandlerFunc(s.UploadHandler)))
	s.mux.Handle("/api/documents/sign", authSvc.AuthMiddleware(http.HandlerFunc(s.SignHandler)))
	s.mux.Handle("/api/documents/share", authSvc.AuthMiddleware(http.HandlerFunc(s.ShareHandler)))
	s.mux.Handle("/api/documents/transfer", authSvc.AuthMiddleware(http.HandlerFunc(s.TransferHandler)))

	return s
}

// Routes returns the HTTP handler with all registered routes.
func (s *Server) Routes() http.Handler {
	return s.mux
}

// GetInsecureTLSConfig returns a TLS configuration with intentionally insecure
// settings to trigger multiple Konveyor rule violations.
//
// fips-go-tls-00100: InsecureSkipVerify disables certificate validation
// fips-go-tls-00200: MaxVersion caps at TLS 1.2, blocking TLS 1.3
// fips-go-tls-00300: MinVersion allows TLS 1.0 (deprecated)
// fips-go-exp-cipher-00100 through 00201: Hardcoded cipher suites include non-FIPS ciphers
// fips-go-exp-tls-00100 through 00200: TLS version pinning
// fips-go-pqc-exp-00100, 00101: CurvePreferences blocks PQC (X25519 only, no MLKEM)
func (s *Server) GetInsecureTLSConfig() *tls.Config {
	return &tls.Config{
		// fips-go-tls-00100: InsecureSkipVerify disables certificate chain validation
		InsecureSkipVerify: true,

		// fips-go-tls-00200: MaxVersion caps TLS at 1.2, preventing TLS 1.3 negotiation
		MaxVersion: tls.VersionTLS12,

		// fips-go-tls-00300: MinVersion allows deprecated TLS 1.0
		// fips-go-exp-tls-00100: TLS 1.0 pinning is deprecated (RFC 8996)
		// fips-go-exp-tls-00200: TLS version pinning prevents negotiation of stronger versions
		MinVersion: tls.VersionTLS10,

		// fips-go-exp-cipher-00100 through 00201: Hardcoded cipher suites include
		// non-FIPS-approved and weak ciphers (RC4, 3DES, CBC, ChaCha20-Poly1305)
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_RC4_128_SHA,                      // fips-go-exp-cipher-00100: RC4 — broken
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,                 // fips-go-exp-cipher-00101: 3DES — deprecated
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,                  // fips-go-exp-cipher-00200: CBC — vulnerable to padding oracle
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,            // fips-go-exp-cipher-00200: CBC mode
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,   // fips-go-exp-cipher-00201: ChaCha20-Poly1305 — not FIPS
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, // fips-go-exp-cipher-00201: ChaCha20-Poly1305 — not FIPS
		},

		// fips-go-pqc-exp-00100, 00101: CurvePreferences set to X25519 only,
		// which blocks ML-KEM hybrid key exchange (requires X25519MLKEM768).
		CurvePreferences: []tls.CurveID{
			tls.X25519,   // fips-go-pqc-exp-00100: X25519 only — no ML-KEM hybrid key exchange
			tls.CurveP256, // fips-go-pqc-exp-00101: CurvePreferences blocks PQC (no X25519MLKEM768)
		},
	}
}

// ListenAndServeTLS starts the HTTPS server with insecure TLS configuration.
func (s *Server) ListenAndServeTLS(certFile, keyFile string) error {
	srv := &http.Server{
		Addr:      ":8443",
		Handler:   s.mux,
		TLSConfig: s.GetInsecureTLSConfig(),
	}

	log.Printf("Starting HTTPS server on :8443 (insecure TLS config)")
	return srv.ListenAndServeTLS(certFile, keyFile)
}

// RegisterHandler handles POST /api/register — creates a new user with
// bcrypt-hashed password.
func (s *Server) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	user, err := s.auth.RegisterUser(req.Email, req.Password)
	if err != nil {
		http.Error(w, fmt.Sprintf("registration failed: %v", err), http.StatusConflict)
		return
	}

	// Also generate a session ID (uses math/rand — insecure)
	sessionID := s.auth.GenerateSessionID()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"user_id":    user.ID,
		"email":      user.Email,
		"session_id": sessionID,
	})
}

// LoginHandler handles POST /api/login — validates credentials and returns
// JWT tokens signed with multiple algorithms.
func (s *Server) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	token, err := s.auth.Authenticate(req.Email, req.Password)
	if err != nil {
		http.Error(w, fmt.Sprintf("authentication failed: %v", err), http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"token": token,
	})
}

// UploadHandler handles POST /api/documents — encrypts document with specified
// algorithm, auto-signs with RSA, and stores in vault.
func (s *Server) UploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	algo := r.URL.Query().Get("algo")
	if algo == "" {
		algo = "blowfish" // default encryption algorithm
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}

	// Encrypt and store document
	doc, err := s.vault.StoreDocument(r.URL.Query().Get("name"), body, algo)
	if err != nil {
		http.Error(w, fmt.Sprintf("upload failed: %v", err), http.StatusInternalServerError)
		return
	}

	// Auto-sign after encryption (server calls signing, not vault)
	signed, err := s.signing.SignDocument(doc.EncryptedContent, "rsa")
	if err != nil {
		log.Printf("auto-sign failed: %v", err)
	} else {
		doc.Signature = signed.Signature
		doc.SignatureAlgorithm = signed.Algorithm
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"document_id": doc.ID,
		"name":        doc.Name,
		"algorithm":   doc.EncryptionAlgorithm,
		"checksum":    doc.Checksum,
		"signed":      doc.SignatureAlgorithm != "",
	})
}

// SignHandler handles POST /api/documents/{id}/sign — signs document with
// specified algorithm.
func (s *Server) SignHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	docID := r.URL.Query().Get("id")
	algo := r.URL.Query().Get("algo")
	if algo == "" {
		algo = "rsa"
	}

	doc, err := s.vault.RetrieveDocument(docID)
	if err != nil {
		http.Error(w, fmt.Sprintf("document not found: %v", err), http.StatusNotFound)
		return
	}

	signed, err := s.signing.SignDocument(doc.EncryptedContent, algo)
	if err != nil {
		http.Error(w, fmt.Sprintf("signing failed: %v", err), http.StatusInternalServerError)
		return
	}

	doc.Signature = signed.Signature
	doc.SignatureAlgorithm = signed.Algorithm

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"document_id": doc.ID,
		"algorithm":   signed.Algorithm,
		"signed":      true,
	})
}

// ShareHandler handles POST /api/documents/{id}/share — performs key exchange
// and re-encrypts the document key for the recipient.
func (s *Server) ShareHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	docID := r.URL.Query().Get("id")
	recipientID := r.URL.Query().Get("recipient")
	if docID == "" || recipientID == "" {
		http.Error(w, "missing id or recipient parameter", http.StatusBadRequest)
		return
	}

	shared, err := s.sharing.ShareDocument(docID, recipientID)
	if err != nil {
		http.Error(w, fmt.Sprintf("sharing failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"share_id":     shared.ID,
		"document_id":  shared.DocumentID,
		"recipient_id": shared.RecipientID,
		"shared":       true,
	})
}

// TransferHandler handles POST /api/documents/{id}/transfer — sends a document
// via SSH or encrypts it with PGP for external delivery.
func (s *Server) TransferHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	docID := r.URL.Query().Get("id")
	method := r.URL.Query().Get("method")
	host := r.URL.Query().Get("host")

	if docID == "" {
		http.Error(w, "missing id parameter", http.StatusBadRequest)
		return
	}
	if method == "" {
		method = "pgp" // default to PGP encryption
	}

	doc, err := s.vault.RetrieveDocument(docID)
	if err != nil {
		http.Error(w, fmt.Sprintf("document not found: %v", err), http.StatusNotFound)
		return
	}

	result, err := s.transfer.TransferDocument(doc.EncryptedContent, method, host)
	if err != nil {
		http.Error(w, fmt.Sprintf("transfer failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"document_id": doc.ID,
		"method":      method,
		"transferred": true,
		"result_size": len(result),
	})
}

// HealthHandler handles GET /health — returns service status.
func (s *Server) HealthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":   "ok",
		"services": []string{"auth", "vault", "signing", "sharing", "transfer"},
	})
}

// StartGRPCServer starts a gRPC server with intentionally insecure credentials.
// fips-go-pqc-exp-00300: gRPC server uses no TLS — all traffic is plaintext.
func (s *Server) StartGRPCServer(addr string) error {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	// Create gRPC server with NO TLS — intentionally insecure
	grpcServer := grpc.NewServer()

	log.Printf("Starting gRPC server on %s (insecure, no TLS)", addr)
	return grpcServer.Serve(lis)
}

// DialGRPCInsecure demonstrates connecting to a gRPC server with insecure
// credentials. This triggers gRPC TLS rules.
// fips-go-pqc-exp-00300: grpc.WithTransportCredentials(insecure.NewCredentials())
// disables TLS for the gRPC client connection.
func DialGRPCInsecure(target string) (*grpc.ClientConn, error) {
	// Intentionally insecure gRPC dial — no TLS for demonstration.
	conn, err := grpc.Dial(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, fmt.Errorf("gRPC dial failed: %w", err)
	}
	return conn, nil
}

// Ensure context import is used (for future gRPC service method signatures).
var _ = context.Background
