// Package checker provides SSL certificate checking functionality.
package checker

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/chensu1234/certwatch/internal/config"
)

// Certificate represents the parsed certificate information.
type Certificate struct {
	Host       string
	Port       int
	Issuer     string
	Subject    string
	ValidFrom  time.Time
	ValidUntil time.Time
	DaysLeft   int
	Status     Status
}

// Status represents the certificate health status.
type Status string

const (
	StatusOK       Status = "OK"
	StatusWarning  Status = "WARNING"
	StatusCritical Status = "CRITICAL"
	StatusError    Status = "ERROR"
)

// Check fetches and analyzes the SSL certificate for a given target.
func Check(target config.Target) (*Certificate, error) {
	// Establish TLS connection
	address := fmt.Sprintf("%s:%d", target.Host, target.Port)
	conn, err := tls.Dial("tcp", address, &tls.Config{
		ServerName:         target.Host,
		InsecureSkipVerify: false,
	})
	if err != nil {
		return &Certificate{
			Host:   target.Host,
			Port:   target.Port,
			Status: StatusError,
		}, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	// Get certificate chain from connection state
	connState := conn.ConnectionState()
	certs := connState.PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates returned")
	}

	// Parse the leaf certificate (first in chain)
	parsedCert := certs[0]
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Calculate days remaining
	daysLeft := int(time.Until(parsedCert.NotAfter).Hours() / 24)

	// Determine status based on thresholds
	status := StatusOK
	if daysLeft < 0 {
		status = StatusCritical
	} else if daysLeft <= target.CriticalDays {
		status = StatusCritical
	} else if daysLeft <= target.WarningDays {
		status = StatusWarning
	}

	return &Certificate{
		Host:       target.Host,
		Port:       target.Port,
		Issuer:     parsedCert.Issuer.String(),
		Subject:    parsedCert.Subject.String(),
		ValidFrom:  parsedCert.NotBefore,
		ValidUntil: parsedCert.NotAfter,
		DaysLeft:   daysLeft,
		Status:     status,
	}, nil
}

// CheckAll checks all configured targets and returns results.
func CheckAll(targets []config.Target) ([]*Certificate, error) {
	results := make([]*Certificate, 0, len(targets))
	for _, target := range targets {
		cert, err := Check(target)
		if err != nil {
			// Create error certificate but continue with others
			results = append(results, &Certificate{
				Host:   target.Host,
				Port:   target.Port,
				Status: StatusError,
			})
			continue
		}
		results = append(results, cert)
	}
	return results, nil
}

// CheckHost performs a quick connectivity check.
func CheckHost(host string, port int, timeout time.Duration) error {
	address := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}
