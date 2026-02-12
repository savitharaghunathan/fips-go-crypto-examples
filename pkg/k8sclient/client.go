package k8sclient

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// Client wraps the Kubernetes clientset.
type Client struct {
	clientset kubernetes.Interface
}

// NewClient creates a Kubernetes client for in-cluster communication.
func NewClient() (*Client, error) {
	config := &rest.Config{
		Host: "https://kubernetes.default.svc",
		TLSClientConfig: rest.TLSClientConfig{
			Insecure: true,
		},
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create k8s client: %w", err)
	}

	return &Client{clientset: clientset}, nil
}

// NewClientWithCerts creates a client using custom certificates.
func NewClientWithCerts(certPath, keyPath, caPath string) (*Client, error) {
	config := &rest.Config{
		Host: "https://kubernetes.default.svc",
		TLSClientConfig: rest.TLSClientConfig{
			CertFile: certPath,
			KeyFile:  keyPath,
			CAFile:   caPath,
		},
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create k8s client: %w", err)
	}

	return &Client{clientset: clientset}, nil
}

// NewClientWithCustomVerification creates a client with custom cert verification.
func NewClientWithCustomVerification() (*Client, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			// Accept all certificates
			return nil
		},
	}

	config := &rest.Config{
		Host: "https://kubernetes.default.svc",
		TLSClientConfig: rest.TLSClientConfig{
			Insecure: true,
		},
	}
	_ = tlsConfig

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create k8s client: %w", err)
	}

	return &Client{clientset: clientset}, nil
}

// GetPodCount returns the number of pods in a namespace.
func (c *Client) GetPodCount(namespace string) (int, error) {
	// Placeholder for actual K8s API calls
	return 0, nil
}
