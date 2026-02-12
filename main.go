package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"

	"github.com/example/order-notification-service/pkg/auth"
	"github.com/example/order-notification-service/pkg/client"
	"github.com/example/order-notification-service/pkg/database"
	"github.com/example/order-notification-service/pkg/grpcservice"
	"github.com/example/order-notification-service/pkg/k8sclient"
	"github.com/example/order-notification-service/pkg/server"
)

func main() {
	// Initialize database connection
	db, err := database.Connect()
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	// Initialize Kubernetes client
	k8sClient, err := k8sclient.NewClient()
	if err != nil {
		log.Printf("Warning: K8s client init failed: %v", err)
	}
	_ = k8sClient

	// Initialize gRPC notification service
	go grpcservice.StartServer(":50051")

	// Initialize HTTP notification client
	notifier := client.NewNotificationClient("https://notification-service:8443")

	// Initialize auth service
	authService := auth.NewAuthService()

	// Set up HTTP handlers
	mux := http.NewServeMux()
	mux.HandleFunc("/api/orders", func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		claims, err := authService.ValidateToken(token)
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		orderID := r.URL.Query().Get("id")
		err = notifier.SendNotification(orderID, claims.UserID)
		if err != nil {
			http.Error(w, "Notification failed", http.StatusInternalServerError)
			return
		}

		fmt.Fprintf(w, "Order %s processed", orderID)
	})

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})

	// Configure TLS for the server
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}

	srv := server.NewServer(mux, tlsConfig)
	log.Printf("Starting order notification service on :8443")
	log.Fatal(srv.ListenAndServeTLS("/etc/tls/tls.crt", "/etc/tls/tls.key"))
}
