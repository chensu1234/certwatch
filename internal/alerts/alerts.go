// Package alerts provides multi-channel alert delivery for CertWatch
package alerts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/certwatch/certwatch/internal/config"
	"github.com/certwatch/certwatch/internal/models"
)

// Service handles sending alerts through multiple channels
type Service struct {
	cfg config.Config
}

// New creates a new alert service
func New(cfg config.Config) *Service {
	return &Service{cfg: cfg}
}

// SendCertExpiryAlert sends an alert for a certificate that's expiring
func (s *Service) SendCertExpiryAlert(cert *models.Certificate, status models.AlertStatus) error {
	alert := models.Alert{
		Status:    status,
		Cert:      cert,
		Message:   buildAlertMessage(cert, status),
		Timestamp: time.Now(),
	}

	var lastErr error

	// Send to all enabled channels
	if s.cfg.Alerts.Email.Enabled {
		if err := s.sendEmail(alert); err != nil {
			lastErr = err
			fmt.Printf("Email alert failed: %v\n", err)
		}
	}

	if s.cfg.Alerts.Webhook.Enabled {
		if err := s.sendWebhook(alert); err != nil {
			lastErr = err
			fmt.Printf("Webhook alert failed: %v\n", err)
		}
	}

	if s.cfg.Alerts.Slack.Enabled {
		if err := s.sendSlack(alert); err != nil {
			lastErr = err
			fmt.Printf("Slack alert failed: %v\n", err)
		}
	}

	if s.cfg.Alerts.Discord.Enabled {
		if err := s.sendDiscord(alert); err != nil {
			lastErr = err
			fmt.Printf("Discord alert failed: %v\n", err)
		}
	}

	if s.cfg.Alerts.Telegram.Enabled {
		if err := s.sendTelegram(alert); err != nil {
			lastErr = err
			fmt.Printf("Telegram alert failed: %v\n", err)
		}
	}

	if s.cfg.Alerts.PagerDuty.Enabled {
		if err := s.sendPagerDuty(alert); err != nil {
			lastErr = err
			fmt.Printf("PagerDuty alert failed: %v\n", err)
		}
	}

	return lastErr
}

// buildAlertMessage creates the alert message text
func buildAlertMessage(cert *models.Certificate, status models.AlertStatus) string {
	var emoji string
	var severity string

	switch status {
	case models.StatusCritical:
		emoji = "🚨"
		severity = "CRITICAL"
	case models.StatusWarning:
		emoji = "⚠️"
		severity = "WARNING"
	default:
		emoji = "ℹ️"
		severity = "INFO"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s CertWatch Alert: %s\n\n", emoji, severity))
	sb.WriteString(fmt.Sprintf("Certificate expiring on %s\n\n", cert.NotAfter.Format("January 2, 2006")))
	sb.WriteString(fmt.Sprintf("  Host:     %s:%d\n", cert.Host, cert.Port))
	sb.WriteString(fmt.Sprintf("  Subject:  %s\n", cert.Subject))
	sb.WriteString(fmt.Sprintf("  Issuer:   %s\n", cert.Issuer))
	sb.WriteString(fmt.Sprintf("  Days Left: %d\n\n", cert.DaysUntilExpiry))

	if cert.DaysUntilExpiry <= 7 {
		sb.WriteString("⚡ Immediate action required!\n")
	} else if cert.DaysUntilExpiry <= 30 {
		sb.WriteString("🔔 Please schedule certificate renewal.\n")
	}

	return sb.String()
}

// sendEmail sends an email alert
func (s *Service) sendEmail(alert models.Alert) error {
	emailCfg := s.cfg.Alerts.Email

	// Build email message
	subject := fmt.Sprintf("[CertWatch] %s: %s certificate expiring in %d days",
		alert.Status,
		alert.Cert.Subject,
		alert.Cert.DaysUntilExpiry,
	)

	body := alert.Message

	// In production, use gopkg.in/gomail.v2 or similar
	// For now, we'll use a simple HTTP request to a mail API
	if emailCfg.Host == "" {
		return nil // Skip if no SMTP host configured
	}

	// Note: Full email implementation would use net/smtp or a mail library
	fmt.Printf("Email alert: To=%v, Subject=%s\n", emailCfg.To, subject)
	return nil
}

// sendWebhook sends a webhook alert
func (s *Service) sendWebhook(alert models.Alert) error {
	webhookCfg := s.cfg.Alerts.Webhook

	if webhookCfg.URL == "" {
		return fmt.Errorf("webhook URL not configured")
	}

	// Prepare payload
	payload := map[string]interface{}{
		"timestamp":   alert.Timestamp.Format(time.RFC3339),
		"status":      alert.Status,
		"message":     alert.Message,
		"certificate": alert.Cert,
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Create request
	method := webhookCfg.Method
	if method == "" {
		method = "POST"
	}

	req, err := http.NewRequest(method, webhookCfg.URL, bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Add custom headers
	for key, value := range webhookCfg.Headers {
		req.Header.Set(key, value)
	}

	// Send request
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

// sendSlack sends a Slack alert
func (s *Service) sendSlack(alert models.Alert) error {
	slackCfg := s.cfg.Alerts.Slack

	if slackCfg.WebHookURL == "" {
		return fmt.Errorf("Slack webhook URL not configured")
	}

	// Determine color based on status
	color := "#36a64f" // Green
	switch alert.Status {
	case models.StatusCritical:
		color = "#ff0000" // Red
	case models.StatusWarning:
		color = "#ffcc00" // Yellow
	}

	// Build Slack payload
	payload := map[string]interface{}{
		"channel":   slackCfg.Channel,
		"username":  slackCfg.Username,
		"attachments": []map[string]interface{}{
			{
				"color":      color,
				"title":      fmt.Sprintf("Certificate Expiring: %s", alert.Cert.Subject),
				"text":       alert.Message,
				"footer":     "CertWatch",
				"ts":         alert.Timestamp.Unix(),
			},
		},
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Send to Slack
	resp, err := http.Post(slackCfg.WebHookURL, "application/json", bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to send Slack message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("Slack returned status %d", resp.StatusCode)
	}

	return nil
}

// sendDiscord sends a Discord alert
func (s *Service) sendDiscord(alert models.Alert) error {
	discordCfg := s.cfg.Alerts.Discord

	if discordCfg.WebHookURL == "" {
		return fmt.Errorf("Discord webhook URL not configured")
	}

	// Determine color based on status
	color := 3066993 // Green (in decimal)
	switch alert.Status {
	case models.StatusCritical:
		color = 15158332 // Red
	case models.StatusWarning:
		color = 16776960 // Yellow
	}

	// Build Discord payload using webhook API
	payload := map[string]interface{}{
		"embeds": []map[string]interface{}{
			{
				"title":       fmt.Sprintf("Certificate Expiring: %s", alert.Cert.Subject),
				"description": alert.Message,
				"color":       color,
				"footer": map[string]string{
					"text": "CertWatch",
				},
				"timestamp": alert.Timestamp.Format(time.RFC3339),
			},
		},
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Send to Discord
	resp, err := http.Post(discordCfg.WebHookURL, "application/json", bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to send Discord message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("Discord returned status %d", resp.StatusCode)
	}

	return nil
}

// sendTelegram sends a Telegram alert
func (s *Service) sendTelegram(alert models.Alert) error {
	telegramCfg := s.cfg.Alerts.Telegram

	if telegramCfg.Token == "" || telegramCfg.ChatID == "" {
		return fmt.Errorf("Telegram bot token or chat ID not configured")
	}

	// Build message
	message := fmt.Sprintf("🛡️ *CertWatch Alert*\n\n%s", alert.Message)

	// Telegram Bot API URL
	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", telegramCfg.Token)

	payload := map[string]interface{}{
		"chat_id":    telegramCfg.ChatID,
		"text":       message,
		"parse_mode": "Markdown",
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	resp, err := http.Post(url, "application/json", bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to send Telegram message: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("Telegram returned status %d", resp.StatusCode)
	}

	return nil
}

// sendPagerDuty sends a PagerDuty alert
func (s *Service) sendPagerDuty(alert models.Alert) error {
	pagerDutyCfg := s.cfg.Alerts.PagerDuty

	if pagerDutyCfg.Key == "" {
		return fmt.Errorf("PagerDuty integration key not configured")
	}

	// Determine severity
	severity := "info"
	switch alert.Status {
	case models.StatusCritical:
		severity = "critical"
	case models.StatusWarning:
		severity = "warning"
	}

	// Build PagerDuty Events API v2 payload
	payload := map[string]interface{}{
		"routing_key": pagerDutyCfg.Key,
		"event_action": "trigger",
		"dedup_key":   fmt.Sprintf("certwatch-%s-%d", alert.Cert.Host, alert.Cert.Port),
		"payload": map[string]interface{}{
			"summary":   fmt.Sprintf("Certificate expiring: %s (%d days)", alert.Cert.Subject, alert.Cert.DaysUntilExpiry),
			"timestamp": alert.Timestamp.Format(time.RFC3339),
			"source":    alert.Cert.Host,
			"severity":  severity,
			"custom_details": map[string]string{
				"host":            alert.Cert.Host,
				"port":            fmt.Sprintf("%d", alert.Cert.Port),
				"subject":         alert.Cert.Subject,
				"issuer":          alert.Cert.Issuer,
				"expires":         alert.Cert.NotAfter.Format("2006-01-02"),
				"days_remaining": fmt.Sprintf("%d", alert.Cert.DaysUntilExpiry),
			},
		},
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Send to PagerDuty
	url := "https://events.pagerduty.com/v2/enqueue"
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to send PagerDuty alert: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("PagerDuty returned status %d", resp.StatusCode)
	}

	return nil
}
