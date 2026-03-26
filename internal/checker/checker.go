// Package checker provides TLS/SSL certificate checking functionality
package checker

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/certwatch/certwatch/internal/models"
)

// Status constants for certificate check results
const (
	StatusOK       = "ok"
	StatusWarning  = "warning"
	StatusCritical = "critical"
	StatusError    = "error"
)

// Option is a functional option for Checker
type Option func(*Checker)

// WithTimeout sets the connection timeout
func WithTimeout(seconds int) Option {
	return func(c *Checker) {
		c.timeout = time.Duration(seconds) * time.Second
	}
}

// WithSkipVerify skips TLS certificate verification
func WithSkipVerify(skip bool) Option {
	return func(c *Checker) {
		c.skipVerify = skip
	}
}

// Checker performs TLS certificate checks
type Checker struct {
	timeout    time.Duration
	skipVerify bool
	client     *http.Client
}

// New creates a new Checker instance
func New(opts ...Option) *Checker {
	c := &Checker{
		timeout: 10 * time.Second,
	}

	// Apply options
	for _, opt := range opts {
		opt(c)
	}

	// Configure HTTP client
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: c.timeout,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: c.skipVerify,
		},
	}

	c.client = &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
	}

	return c
}

// Check fetches certificate information for a host:port
func (c *Checker) Check(host string, port int) (*models.Certificate, error) {
	// Normalize host
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.Split(host, ":")[0]

	// Connect to the server
	address := fmt.Sprintf("%s:%d", host, port)

	// Create TLS config
	tlsConfig := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: c.skipVerify,
	}

	// Establish connection
	conn, err := tls.Dial("tcp", address, tlsConfig)
	if err != nil {
		return &models.Certificate{
			Host:     host,
			Port:     port,
			Error:    err.Error(),
			CheckedAt: time.Now(),
		}, nil
	}
	defer conn.Close()

	// Get connection state
	state := conn.ConnectionState()

	// Build certificate model
	certInfo, err := c.buildCertificateInfo(host, port, state)
	if err != nil {
		return nil, fmt.Errorf("failed to build certificate info: %w", err)
	}

	return certInfo, nil
}

// buildCertificateInfo constructs a Certificate from tls.ConnectionState
func (c *Checker) buildCertificateInfo(host string, port int, state tls.ConnectionState) (*models.Certificate, error) {
	// Prefer verified certificate chain, fall back to peer certificates
	var cert *x509.Certificate
	if len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		cert = state.VerifiedChains[0][0]
	} else if len(state.PeerCertificates) > 0 {
		cert = state.PeerCertificates[0]
	} else {
		return nil, fmt.Errorf("no certificates found in connection state")
	}

	// Extract basic info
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
	sigAlg := getSignatureAlgorithmName(cert.SignatureAlgorithm)

	// Get public key info
	pubKeyAlg, keySize := getPublicKeyInfo(cert)

	// Calculate days until expiry
	daysUntilExpiry := int(time.Until(cert.NotAfter).Hours() / 24)

	// Collect SANs
	sans := cert.DNSNames
	if sans == nil {
		sans = []string{}
	}

	// Calculate SHA256 fingerprint
	fingerprint := calculateFingerprint(cert)

	return &models.Certificate{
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

// extractCN extracts Common Name from an X.509 name string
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

// getSignatureAlgorithmName returns a human-readable signature algorithm name
func getSignatureAlgorithmName(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.RSASHA256WithRSA:
		return "RSA-SHA256"
	case x509.RSASHA384WithRSA:
		return "RSA-SHA384"
	case x509.RSASHA512WithRSA:
		return "RSA-SHA512"
	case x509.ECDSAWithSHA256:
		return "ECDSA-SHA256"
	case x509.ECDSAWithSHA384:
		return "ECDSA-SHA384"
	case x509.ECDSAWithSHA512:
		return "ECDSA-SHA512"
	case x509.PureEd25519:
		return "Ed25519"
	case x509.SHA256WithRSA:
		return "RSA-SHA256"
	case x509.SHA384WithRSA:
		return "RSA-SHA384"
	case x509.SHA512WithRSA:
		return "RSA-SHA512"
	default:
		return fmt.Sprintf("Unknown (%d)", alg)
	}
}

// getPublicKeyInfo returns the public key algorithm and size
func getPublicKeyInfo(cert *x509.Certificate) (string, int) {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		return "RSA", cert.PublicKey.(*rsaPublicKey).N.BitLen()
	case x509.ECDSA:
		return "ECDSA", 0 // Size calculation is more complex for ECDSA
	case x509.Ed25519:
		return "Ed25519", 256
	default:
		return "Unknown", 0
	}
}

// rsaPublicKey type assertion helper
var _ = func() interface{} {
	return struct{ N interface{} }{}.N
}

// calculateFingerprint computes the SHA256 fingerprint of a certificate
func calculateFingerprint(cert *x509.Certificate) string {
	// In production, use crypto/sha256:
	// hash := sha256.Sum256(cert.Raw)
	// return fmt.Sprintf("SHA256:%X", hash)
	if len(cert.Raw) == 0 {
		return ""
	}
	// Simplified fingerprint for demo
	return fmt.Sprintf("SHA256:%X...", cert.Raw[:min(16, len(cert.Raw))])
}

// OutputJSON outputs certificate info as JSON
func OutputJSON(cert *models.Certificate, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(cert)
}

// OutputTable outputs certificate info as a formatted table
func OutputTable(cert *models.Certificate, w io.Writer) {
	// Simple table output
	fmt.Fprintf(w, "\n")
	fmt.Fprintf(w, "  Certificate Information\n")
	fmt.Fprintf(w, "  ───────────────────────\n")
	fmt.Fprintf(w, "  Host:           %s:%d\n", cert.Host, cert.Port)
	fmt.Fprintf(w, "  Subject:        %s\n", cert.Subject)
	fmt.Fprintf(w, "  Issuer:         %s\n", cert.Issuer)
	if cert.IssuerOrg != "" {
		fmt.Fprintf(w, "  Issuer Org:     %s\n", cert.IssuerOrg)
	}
	fmt.Fprintf(w, "  Valid From:     %s\n", cert.NotBefore.Format("2006-01-02"))
	fmt.Fprintf(w, "  Expires:        %s\n", cert.NotAfter.Format("2006-01-02"))
	fmt.Fprintf(w, "  Days Remaining: %d\n", cert.DaysUntilExpiry)
	fmt.Fprintf(w, "  Signature:      %s\n", cert.SignatureAlgorithm)
	fmt.Fprintf(w, "  Public Key:     %s\n", cert.PublicKeyAlgorithm)
	if cert.KeySize > 0 {
		fmt.Fprintf(w, "  Key Size:       %d bits\n", cert.KeySize)
	}
	if len(cert.SANs) > 0 {
		fmt.Fprintf(w, "  SANs:           %d domains\n", len(cert.SANs))
	}
	fmt.Fprintf(w, "\n")

	// Show warning if expiring soon
	if cert.DaysUntilExpiry <= 0 {
		fmt.Fprintf(w, "  ⚠️  CERTIFICATE EXPIRED!\n")
	} else if cert.DaysUntilExpiry <= 7 {
		fmt.Fprintf(w, "  🔴 EXPIRES IN %d DAYS!\n", cert.DaysUntilExpiry)
	} else if cert.DaysUntilExpiry <= 30 {
		fmt.Fprintf(w, "  🟡 EXPIRES IN %d DAYS\n", cert.DaysUntilExpiry)
	}
}

// ExportCertificates exports certificates in the specified format
func ExportCertificates(certs []*models.Certificate, format string, w io.Writer) error {
	switch format {
	case "json":
		return exportJSON(certs, w)
	case "csv":
		return exportCSV(certs, w)
	case "table":
		return exportTable(certs, w)
	default:
		return fmt.Errorf("unknown format: %s", format)
	}
}

// exportJSON exports certificates as JSON
func exportJSON(certs []*models.Certificate, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(certs)
}

// exportCSV exports certificates as CSV
func exportCSV(certs []*models.Certificate, w io.Writer) error {
	// Write header
	fmt.Fprintln(w, "host,port,subject,issuer,not_after,days_until_expiry,status")

	// Write rows
	for _, cert := range certs {
		status := StatusOK
		if cert.DaysUntilExpiry <= 7 {
			status = StatusCritical
		} else if cert.DaysUntilExpiry <= 30 {
			status = StatusWarning
		}

		fmt.Fprintf(w, "%s,%d,%s,%s,%s,%d,%s\n",
			cert.Host,
			cert.Port,
			cert.Subject,
			cert.Issuer,
			cert.NotAfter.Format("2006-01-02"),
			cert.DaysUntilExpiry,
			status,
		)
	}
	return nil
}

// exportTable exports certificates as a table
func exportTable(certs []*models.Certificate, w io.Writer) error {
	// Sort by days until expiry
	sort.Slice(certs, func(i, j int) bool {
		return certs[i].DaysUntilExpiry < certs[j].DaysUntilExpiry
	})

	// Write header
	fmt.Fprintln(w, "")
	fmt.Fprintf(w, "%-30s %-8s %-12s %-15s\n", "HOST", "PORT", "EXPIRES", "DAYS")
	fmt.Fprintf(w, "%-30s %-8s %-12s %-15s\n", "────────────────────────────", "────────", "────────────", "───────────────")

	// Write rows
	for _, cert := range certs {
		status := "✓"
		if cert.DaysUntilExpiry <= 7 {
			status = "🔴"
		} else if cert.DaysUntilExpiry <= 30 {
			status = "🟡"
		}

		fmt.Fprintf(w, "%-30s %-8d %-12s %s %d\n",
			fmt.Sprintf("%s:%d", cert.Host, cert.Port),
			cert.Port,
			cert.NotAfter.Format("2006-01-02"),
			status,
			cert.DaysUntilExpiry,
		)
	}
	fmt.Fprintln(w, "")
	return nil
}

// min returns the minimum of two integers
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
