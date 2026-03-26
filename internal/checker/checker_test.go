// Package tests contains integration tests for CertWatch
package tests

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/certwatch/certwatch/internal/checker"
	"github.com/certwatch/certwatch/internal/config"
	"github.com/certwatch/certwatch/internal/models"
)

// TestCertificateJSON tests that certificates can be serialized to JSON
func TestCertificateJSON(t *testing.T) {
	cert := &models.Certificate{
		Host:               "example.com",
		Port:               443,
		Subject:            "example.com",
		Issuer:             "Let's Encrypt",
		IssuerOrg:          "Let's Encrypt",
		SerialNumber:       "1234567890",
		NotBefore:          time.Now().AddDate(0, -1, 0),
		NotAfter:           time.Now().AddDate(0, 1, 0),
		SignatureAlgorithm: "RSA-SHA256",
		PublicKeyAlgorithm: "RSA",
		KeySize:            2048,
		SANs:               []string{"example.com", "www.example.com"},
		IsCA:               false,
		DaysUntilExpiry:    30,
		CheckedAt:          time.Now(),
	}

	// Test serialization
	data, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("Failed to marshal certificate: %v", err)
	}

	// Test deserialization
	var decoded models.Certificate
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal certificate: %v", err)
	}

	// Verify fields
	if decoded.Host != cert.Host {
		t.Errorf("Expected host %s, got %s", cert.Host, decoded.Host)
	}
	if decoded.Subject != cert.Subject {
		t.Errorf("Expected subject %s, got %s", cert.Subject, decoded.Subject)
	}
	if decoded.DaysUntilExpiry != cert.DaysUntilExpiry {
		t.Errorf("Expected days %d, got %d", cert.DaysUntilExpiry, decoded.DaysUntilExpiry)
	}
}

// TestCheckerStatus tests the certificate status calculation
func TestCheckerStatus(t *testing.T) {
	tests := []struct {
		name        string
		days        int
		critical    int
		warning     int
		expectOK    bool
		expectWarn  bool
		expectCrit  bool
	}{
		{"Far from expiry", 60, 7, 30, true, false, false},
		{"Within warning", 20, 7, 30, false, true, false},
		{"Within critical", 5, 7, 30, false, false, true},
		{"At warning boundary", 30, 7, 30, false, true, false},
		{"At critical boundary", 7, 7, 30, false, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &models.Certificate{
				Host:            "test.example.com",
				Port:            443,
				DaysUntilExpiry: tt.days,
			}

			status := cert.Status(tt.critical, tt.warning)

			if tt.expectOK && status != models.StatusOK {
				t.Errorf("Expected status OK, got %s", status)
			}
			if tt.expectWarn && status != models.StatusWarning {
				t.Errorf("Expected status Warning, got %s", status)
			}
			if tt.expectCrit && status != models.StatusCritical {
				t.Errorf("Expected status Critical, got %s", status)
			}
		})
	}
}

// TestConfigDefaults tests that default configuration is valid
func TestConfigDefaults(t *testing.T) {
	cfg := config.Default()

	if cfg.Thresholds.Critical <= 0 {
		t.Error("Critical threshold should be positive")
	}
	if cfg.Thresholds.Warning <= 0 {
		t.Error("Warning threshold should be positive")
	}
	if cfg.Thresholds.Critical > cfg.Thresholds.Warning {
		t.Error("Critical threshold should be <= warning threshold")
	}
	if cfg.CheckInterval == "" {
		t.Error("Check interval should not be empty")
	}
}

// TestConfigValidation tests configuration validation
func TestConfigValidation(t *testing.T) {
	// Valid config
	validCfg := config.Config{
		CheckInterval: "24h",
		LogLevel:      "info",
		Thresholds: config.ThresholdsConfig{
			Critical: 7,
			Warning:  30,
		},
	}

	if err := validCfg.Validate(); err != nil {
		t.Errorf("Valid config should pass validation: %v", err)
	}

	// Invalid: critical > warning
	invalidCfg := validCfg
	invalidCfg.Thresholds.Critical = 30
	invalidCfg.Thresholds.Warning = 7

	if err := invalidCfg.Validate(); err == nil {
		t.Error("Invalid config should fail validation")
	}
}

// TestCertificateExpiry tests certificate expiry detection
func TestCertificateExpiry(t *testing.T) {
	cert := &models.Certificate{
		NotAfter:       time.Now().AddDate(0, 0, -1), // Yesterday
		DaysUntilExpiry: -1,
	}

	if !cert.IsExpired() {
		t.Error("Certificate should be expired")
	}

	futureCert := &models.Certificate{
		NotAfter:       time.Now().AddDate(1, 0, 0), // 1 year from now
		DaysUntilExpiry: 365,
	}

	if futureCert.IsExpired() {
		t.Error("Certificate should not be expired")
	}

	if !futureCert.IsExpiringSoon(100) {
		t.Error("Certificate should be expiring soon within 100 days")
	}
}

// TestConfigEnvExpansion tests environment variable expansion
func TestConfigEnvExpansion(t *testing.T) {
	// Set test environment variable
	os.Setenv("TEST_CERTWATCH_VALUE", "test-secret")
	defer os.Unsetenv("TEST_CERTWATCH_VALUE")

	// Create a temporary config file
	content := `
smtp_password: "\${TEST_CERTWATCH_VALUE}"
`

	// Write to temp file
	tmpFile, err := os.CreateTemp("", "certwatch-test-*.yaml")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(content); err != nil {
		t.Fatalf("Failed to write temp file: %v", err)
	}
	tmpFile.Close()

	// Load config
	cfg, err := config.Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	if cfg.Alerts.Email.Password != "test-secret" {
		t.Errorf("Expected password 'test-secret', got '%s'", cfg.Alerts.Email.Password)
	}
}

// TestAlertStatus tests alert status constants
func TestAlertStatus(t *testing.T) {
	statuses := []models.AlertStatus{
		models.StatusOK,
		models.StatusWarning,
		models.StatusCritical,
		models.StatusError,
	}

	for _, status := range statuses {
		if status == "" {
			t.Errorf("Alert status should not be empty")
		}
	}
}
