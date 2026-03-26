// Package store provides certificate state persistence for CertWatch
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/certwatch/certwatch/internal/models"
)

// Store handles persistent storage of certificate information
type Store struct {
	mu       sync.RWMutex
	path     string
	certs    map[string]*models.Certificate
	modified bool
}

// New creates a new certificate store
func New(path string) *Store {
	s := &Store{
		path:  path,
		certs: make(map[string]*models.Certificate),
	}

	// Ensure directory exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		fmt.Printf("Warning: failed to create store directory: %v\n", err)
	}

	// Load existing data
	s.load()

	return s
}

// load reads certificate data from disk
func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check if file exists
	if _, err := os.Stat(s.path); os.IsNotExist(err) {
		return nil // No data yet
	}

	// Read file
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("failed to read store: %w", err)
	}

	// Parse JSON
	var certs []*models.Certificate
	if err := json.Unmarshal(data, &certs); err != nil {
		return fmt.Errorf("failed to parse store: %w", err)
	}

	// Build map
	for _, cert := range certs {
		key := s.makeKey(cert)
		s.certs[key] = cert
	}

	return nil
}

// save writes certificate data to disk
func (s *Store) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Convert map to slice
	certs := make([]*models.Certificate, 0, len(s.certs))
	for _, cert := range s.certs {
		certs = append(certs, cert)
	}

	// Serialize
	data, err := json.MarshalIndent(certs, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal certificates: %w", err)
	}

	// Write file
	if err := os.WriteFile(s.path, data, 0644); err != nil {
		return fmt.Errorf("failed to write store: %w", err)
	}

	s.modified = false
	return nil
}

// makeKey generates a unique key for a certificate
func (s *Store) makeKey(cert *models.Certificate) string {
	return fmt.Sprintf("%s:%d", cert.Host, cert.Port)
}

// Save stores a certificate
func (s *Store) Save(cert *models.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := s.makeKey(cert)

	// Check if this is new or updated
	existing, ok := s.certs[key]
	if !ok || !s.certChanged(existing, cert) {
		s.modified = true
	}

	s.certs[key] = cert

	return s.save()
}

// certChanged checks if a certificate has meaningfully changed
func (s *Store) certChanged(old, new *models.Certificate) bool {
	if old.DaysUntilExpiry != new.DaysUntilExpiry {
		return true
	}
	if old.Error != new.Error {
		return true
	}
	if old.NotAfter != new.NotAfter {
		return true
	}
	return false
}

// Get retrieves a certificate by host:port
func (s *Store) Get(host string, port int) (*models.Certificate, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key := fmt.Sprintf("%s:%d", host, port)
	cert, ok := s.certs[key]
	return cert, ok
}

// GetAll returns all stored certificates
func (s *Store) GetAll() ([]*models.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	certs := make([]*models.Certificate, 0, len(s.certs))
	for _, cert := range s.certs {
		certs = append(certs, cert)
	}

	return certs, nil
}

// Delete removes a certificate from the store
func (s *Store) Delete(host string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := fmt.Sprintf("%s:%d", host, port)
	delete(s.certs, key)
	s.modified = true

	return s.save()
}

// GetExpiring returns certificates expiring within the given number of days
func (s *Store) GetExpiring(days int) ([]*models.Certificate, error) {
	certs, err := s.GetAll()
	if err != nil {
		return nil, err
	}

	var expiring []*models.Certificate
	for _, cert := range certs {
		if cert.DaysUntilExpiry <= days {
			expiring = append(expiring, cert)
		}
	}

	return expiring, nil
}

// GetByIssuer returns certificates from a specific issuer
func (s *Store) GetByIssuer(issuer string) ([]*models.Certificate, error) {
	certs, err := s.GetAll()
	if err != nil {
		return nil, err
	}

	var matching []*models.Certificate
	for _, cert := range certs {
		if cert.Issuer == issuer {
			matching = append(matching, cert)
		}
	}

	return matching, nil
}

// Stats returns statistics about the certificate store
func (s *Store) Stats() (StoreStats, error) {
	certs, err := s.GetAll()
	if err != nil {
		return StoreStats{}, err
	}

	stats := StoreStats{
		Total: len(certs),
	}

	for _, cert := range certs {
		if cert.Error != "" {
			stats.Errors++
		} else if cert.DaysUntilExpiry <= 7 {
			stats.Critical++
		} else if cert.DaysUntilExpiry <= 30 {
			stats.Warning++
		} else {
			stats.OK++
		}

		if cert.IsCA {
			stats.CACerts++
		}
	}

	return stats, nil
}

// StoreStats holds statistics about stored certificates
type StoreStats struct {
	Total   int `json:"total"`
	OK      int `json:"ok"`
	Warning int `json:"warning"`
	Critical int `json:"critical"`
	Errors  int `json:"errors"`
	CACerts int `json:"ca_certs"`
}

// Backup creates a timestamped backup of the store
func (s *Store) Backup() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Generate backup filename
	now := time.Now().Format("20060102-150405")
	backupPath := fmt.Sprintf("%s.backup.%s", s.path, now)

	// Read current file
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("failed to read store for backup: %w", err)
	}

	// Write backup
	if err := os.WriteFile(backupPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write backup: %w", err)
	}

	return nil
}

// CleanOldBackups removes backups older than the specified duration
func (s *Store) CleanOldBackups(maxAge time.Duration) error {
	dir := filepath.Dir(s.path)
	pattern := filepath.Base(s.path) + ".backup.*"

	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return fmt.Errorf("failed to find backups: %w", err)
	}

	cutoff := time.Now().Add(-maxAge)

	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			continue
		}

		if info.ModTime().Before(cutoff) {
			if err := os.Remove(match); err != nil {
				fmt.Printf("Warning: failed to remove old backup %s: %v\n", match, err)
			}
		}
	}

	return nil
}

// Close ensures any pending writes are flushed
func (s *Store) Close() error {
	if s.modified {
		return s.save()
	}
	return nil
}
