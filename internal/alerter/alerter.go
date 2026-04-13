// Package alerter provides notification functionality for certificate alerts.
package alerter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/chensu1234/certwatch/internal/checker"
	"github.com/chensu1234/certwatch/internal/config"
)

// Alerter defines the interface for sending alerts.
type Alerter interface {
	Send(cert *checker.Certificate) error
	Name() string
}

// Manager handles all configured alert channels.
type Manager struct {
	channels []Alerter
}

// NewManager creates an alerter manager from configuration.
func NewManager(cfg *config.Config) *Manager {
	m := &Manager{channels: make([]Alerter, 0)}

	if cfg.Alerts.Email.Enabled {
		m.channels = append(m.channels, NewEmailAlerter(cfg.Alerts.Email))
	}
	if cfg.Alerts.Slack.Enabled {
		m.channels = append(m.channels, NewSlackAlerter(cfg.Alerts.Slack))
	}
	if cfg.Alerts.Webhook.Enabled {
		m.channels = append(m.channels, NewWebhookAlerter(cfg.Alerts.Webhook))
	}

	return m
}

// Send dispatches an alert through all configured channels.
func (m *Manager) Send(cert *checker.Certificate) error {
	for _, ch := range m.channels {
		if err := ch.Send(cert); err != nil {
			fmt.Printf("⚠️ %s alert failed: %v\n", ch.Name(), err)
		}
	}
	return nil
}

// HasChannels returns true if any alert channel is configured.
func (m *Manager) HasChannels() bool {
	return len(m.channels) > 0
}

// --- Email Alerter ---

// EmailAlerter sends alerts via SMTP email.
type EmailAlerter struct {
	cfg config.EmailConfig
}

// NewEmailAlerter creates a new email alerter.
func NewEmailAlerter(cfg config.EmailConfig) *EmailAlerter {
	return &EmailAlerter{cfg: cfg}
}

// Name returns the alerter name.
func (a *EmailAlerter) Name() string {
	return "Email"
}

// Send sends an email alert for the certificate.
func (a *EmailAlerter) Send(cert *checker.Certificate) error {
	subject := fmt.Sprintf("[CertWatch] %s - Certificate %s", cert.Host, cert.Status)
	_ = fmt.Sprintf(`SSL Certificate Alert

Host: %s:%d
Status: %s
Issuer: %s
Subject: %s
Valid Until: %s
Days Left: %d

--
Sent by CertWatch
`, cert.Host, cert.Port, cert.Status, cert.Issuer, cert.Subject,
		cert.ValidUntil.Format(time.RFC1123), cert.DaysLeft)

	// Note: Full SMTP implementation would require net/smtp package
	// This is a simplified placeholder
	fmt.Printf("📧 Email alert would be sent to: %s\n", strings.Join(a.cfg.To, ", "))
	fmt.Printf("   Subject: %s\n", subject)
	return nil
}

// --- Slack Alerter ---

// SlackAlerter sends alerts to a Slack webhook.
type SlackAlerter struct {
	cfg config.SlackConfig
}

// NewSlackAlerter creates a new Slack alerter.
func NewSlackAlerter(cfg config.SlackConfig) *SlackAlerter {
	return &SlackAlerter{cfg: cfg}
}

// Name returns the alerter name.
func (a *SlackAlerter) Name() string {
	return "Slack"
}

// Send sends a Slack notification for the certificate.
func (a *SlackAlerter) Send(cert *checker.Certificate) error {
	// Choose color based on status
	color := "#36a64f" // green
	if cert.Status == checker.StatusWarning {
		color = "#ff9800" // orange
	} else if cert.Status == checker.StatusCritical {
		color = "#f44336" // red
	}

	fields := []map[string]interface{}{
			{"title": "Host", "value": fmt.Sprintf("%s:%d", cert.Host, cert.Port), "short": true},
			{"title": "Status", "value": string(cert.Status), "short": true},
			{"title": "Days Left", "value": fmt.Sprintf("%d", cert.DaysLeft), "short": true},
			{"title": "Expires", "value": cert.ValidUntil.Format("2006-01-02"), "short": true},
			{"title": "Issuer", "value": cert.Issuer, "short": false},
		}

	payload := map[string]interface{}{
		"attachments": []map[string]interface{}{
			{"color": color, "fields": fields},
		},
	}

	return a.sendWebhook(payload)
}

// sendWebhook sends a payload to the Slack webhook URL.
func (a *SlackAlerter) sendWebhook(payload map[string]interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	resp, err := http.Post(a.cfg.WebhookURL, "application/json", bytes.NewBuffer(data))
	if err != nil {
		return fmt.Errorf("failed to send webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}

// --- Webhook Alerter ---

// WebhookAlerter sends alerts to a generic webhook endpoint.
type WebhookAlerter struct {
	cfg config.WebhookConfig
}

// NewWebhookAlerter creates a new webhook alerter.
func NewWebhookAlerter(cfg config.WebhookConfig) *WebhookAlerter {
	return &WebhookAlerter{cfg: cfg}
}

// Name returns the alerter name.
func (a *WebhookAlerter) Name() string {
	return "Webhook"
}

// Send sends a webhook alert for the certificate.
func (a *WebhookAlerter) Send(cert *checker.Certificate) error {
	payload := map[string]interface{}{
		"host":       cert.Host,
		"port":       cert.Port,
		"issuer":     cert.Issuer,
		"subject":    cert.Subject,
		"valid_from": cert.ValidFrom.Format(time.RFC3339),
		"valid_until": cert.ValidUntil.Format(time.RFC3339),
		"days_left":  cert.DaysLeft,
		"status":     string(cert.Status),
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	method := a.cfg.Method
	if method == "" {
		method = "POST"
	}

	req, err := http.NewRequest(method, a.cfg.URL, bytes.NewBuffer(data))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}

// Field represents a Slack message field.
type Field struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}
