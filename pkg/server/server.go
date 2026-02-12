package server

import (
	"crypto/tls"
	"net/http"
)

// NewServer creates an HTTP server with the provided TLS configuration.
func NewServer(handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:      ":8443",
		Handler:   handler,
		TLSConfig: tlsConfig,
	}
}

// NewInternalServer creates an internal API server with its own TLS settings.
func NewInternalServer(handler http.Handler) *http.Server {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	cfg.CipherSuites = []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384}

	return &http.Server{
		Addr:      ":9443",
		Handler:   handler,
		TLSConfig: cfg,
	}
}
