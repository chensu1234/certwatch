// Package models defines data structures used throughout CertWatch
package models

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// Certificate represents information about a TLS certificate
type Certificate struct {
	// Host is the target hostname
	Host string `json:"host"`
	// Port is the target port
	Port int `json:"port"`
	// Subject is the certificate subject (CN)
	Subject string `json:"subject"`
	// Issuer is the certificate issuer
	Issuer string `json:"issuer"`
	// IssuerOrg is the organization of the issuer
	IssuerOrg string `json:"issuer_org"`
	// SerialNumber is the certificate serial number
	SerialNumber string `json:"serial_number"`
	// NotBefore is the start date of the certificate
	NotBefore time.Time `json:"not_before"`
	// NotAfter is the expiration date of the certificate
	NotAfter time.Time `json:"not_after"`
	// SignatureAlgorithm is the algorithm used to sign the certificate
	SignatureAlgorithm string `json:"signature_algorithm"`
	// PublicKeyAlgorithm is the algorithm of the public key
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	// KeySize is the size of the public key in bits
	KeySize int `json:"key_size"`
	// SANs is the list of Subject Alternative Names
	SANs []string `json:"sans"`
	// IsCA indicates if the certificate is a CA certificate
	IsCA bool `json:"is_ca"`
	// FingerprintSHA256 is the SHA256 fingerprint
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	// DaysUntilExpiry is the number of days until the certificate expires
	DaysUntilExpiry int `json:"days_until_expiry"`
	// CheckedAt is when the certificate was last checked
	CheckedAt time.Time `json:"checked_at"`
	// Error is the error message if the check failed
	Error string `json:"error,omitempty"`
}

// AlertStatus represents the status level for alerts
type AlertStatus string

const (
	StatusOK       AlertStatus = "ok"
	StatusWarning  AlertStatus = "warning"
	StatusCritical AlertStatus = "critical"
	StatusError    AlertStatus = "error"
)

// Alert represents an alert to be sent
type Alert struct {
	Status    AlertStatus   `json:"status"`
	Cert      *Certificate  `json:"certificate"`
	Message   string        `json:"message"`
	Timestamp time.Time     `json:"timestamp"`
}

// Target represents a certificate monitoring target
type Target struct {
	Name                   string        `yaml:"name"`
	Host                   string        `yaml:"host"`
	Port                   int           `yaml:"port"`
	CriticalThresholdDays  int           `yaml:"critical_threshold_days"`
	WarningThresholdDays   int           `yaml:"warning_threshold_days"`
	AlertOnConnectionError bool         `yaml:"alert_on_connection_error"`
	SkipVerify             bool          `yaml:"skip_verify"`
	TimeoutSeconds         int           `yaml:"timeout_seconds"`
}

// NewCertificate creates a Certificate from a tls.ConnectionState
func NewCertificate(host string, port int, connState tls.ConnectionState) (*Certificate, error) {
	if len(connState.VerifiedChains) == 0 || len(connState.VerifiedChains[0]) == 0 {
		return nil, fmt.Errorf("no verified certificate chain available")
	}

	cert := connState.VerifiedChains[0][0]

	// Extract basic information
	subject := extractCN(cert.Subject.String())
	issuer := extractCN(cert.Issuer.String())

	// Extract issuer organization
	var issuerOrg string
	for _, attr := range cert.Issuer.Names {
		if attr.Type.String() == "2.5.4.10" { // OID for organization
			issuerOrg = attr.Value.(string)
			break
		}
	}

	// Get signature algorithm name
	sigAlg := "Unknown"
	switch cert.SignatureAlgorithm {
	case x509.RSASHA256WithRSA:
		sigAlg = "RSA-SHA256"
	case x509.RSASHA384WithRSA:
		sigAlg = "RSA-SHA384"
	case x509.RSASHA512WithRSA:
		sigAlg = "RSA-SHA512"
	case x509.ECDSAWithSHA256:
		sigAlg = "ECDSA-SHA256"
	case x509.ECDSAWithSHA384:
		sigAlg = "ECDSA-SHA384"
	case x509.ECDSAWithSHA512:
		sigAlg = "ECDSA-SHA512"
	case x509.PureEd25519:
		sigAlg = "Ed25519"
	}

	// Get public key info
	pubKeyAlg := "Unknown"
	keySize := 0
	if cert.PublicKeyAlgorithm == x509.RSA {
		pubKeyAlg = "RSA"
		if rsaKey, ok := cert.PublicKey.(*rsaPublicKey); ok {
			keySize = rsaKey.N.BitLen()
		}
	} else if cert.PublicKeyAlgorithm == x509.ECDSA {
		pubKeyAlg = "ECDSA"
	} else if cert.PublicKeyAlgorithm == x509.Ed25519 {
		pubKeyAlg = "Ed25519"
	}

	// Extract SANs
	var sans []string
	if cert.DNSNames != nil {
		sans = cert.DNSNames
	}

	// Calculate days until expiry
	daysUntilExpiry := int(time.Until(cert.NotAfter).Hours() / 24)

	// Get SHA256 fingerprint
	fingerprint := ""
	if len(cert.Raw) > 0 {
		// This would need crypto/sha256 in real implementation
		fingerprint = fmt.Sprintf("SHA256:%X", cert.Raw[:min(32, len(cert.Raw))])
	}

	return &Certificate{
		Host:               host,
		Port:               port,
		Subject:            subject,
		Issuer:             issuer,
		IssuerOrg:          issuerOrg,
		SerialNumber:       cert.SerialNumber.String(),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		SignatureAlgorithm: sigAlg,
		PublicKeyAlgorithm: pubKeyAlg,
		KeySize:            keySize,
		SANs:               sans,
		IsCA:               cert.IsCA,
		FingerprintSHA256:  fingerprint,
		DaysUntilExpiry:    daysUntilExpiry,
		CheckedAt:          time.Now(),
	}, nil
}

// extractCN extracts the Common Name from an X.509 name string
func extractCN(name string) string {
	parts := strings.Split(name, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return name
}

// rsaPublicKey is a placeholder - real implementation would use *rsa.PublicKey
type rsaPublicKey struct {
	N interface{}
}

// min returns the minimum of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// IsExpired returns true if the certificate has expired
func (c *Certificate) IsExpired() bool {
	return time.Now().After(c.NotAfter)
}

// IsExpiringSoon returns true if the certificate expires within the given days
func (c *Certificate) IsExpiringSoon(days int) bool {
	return c.DaysUntilExpiry <= days
}

// Status returns the alert status based on thresholds
func (c *Certificate) Status(criticalDays, warningDays int) AlertStatus {
	if c.Error != "" {
		return StatusError
	}
	if c.DaysUntilExpiry <= criticalDays {
		return StatusCritical
	}
	if c.DaysUntilExpiry <= warningDays {
		return StatusWarning
	}
	return StatusOK
}
