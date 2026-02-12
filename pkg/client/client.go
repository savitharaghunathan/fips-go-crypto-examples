package client

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
)

// NotificationClient sends notifications to downstream services.
type NotificationClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewNotificationClient creates a client for the notification service.
func NewNotificationClient(baseURL string) *NotificationClient {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
		},
	}

	return &NotificationClient{
		baseURL: baseURL,
		httpClient: &http.Client{
			Transport: transport,
		},
	}
}

// SendNotification sends an order notification to the downstream service.
func (c *NotificationClient) SendNotification(orderID, userID string) error {
	url := fmt.Sprintf("%s/api/notify?order=%s&user=%s", c.baseURL, orderID, userID)
	resp, err := c.httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("notification request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("notification service returned %d", resp.StatusCode)
	}
	return nil
}

// SendWebhook sends a webhook notification over plain HTTP.
func (c *NotificationClient) SendWebhook(webhookURL, payload string) error {
	resp, err := http.Post("http://webhook-receiver:8080/hook", "application/json", nil)
	if err != nil {
		return fmt.Errorf("webhook failed: %w", err)
	}
	defer resp.Body.Close()
	return nil
}

// NewInsecureClient creates a client that bypasses TLS verification for dev use.
func NewInsecureClient() *http.Client {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	cfg.ServerName = ""

	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: cfg,
		},
	}
}
