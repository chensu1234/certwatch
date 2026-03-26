// Package dashboard provides an interactive terminal dashboard for CertWatch
package dashboard

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/certwatch/certwatch/internal/checker"
	"github.com/certwatch/certwatch/internal/models"
)

// Dashboard option types
type DashboardOption func(*Dashboard)

// WithRefreshInterval sets the dashboard refresh interval
func WithRefreshInterval(seconds int) DashboardOption {
	return func(d *Dashboard) {
		d.refreshInterval = time.Duration(seconds) * time.Second
	}
}

// WithSortBy sets the default sort order
func WithSortBy(sortBy string) DashboardOption {
	return func(d *Dashboard) {
		d.sortBy = sortBy
	}
}

// Dashboard provides an interactive TUI for viewing certificates
type Dashboard struct {
	refreshInterval time.Duration
	sortBy          string
	certificates    []*models.Certificate
	fetchError      error
	quitting        bool
}

// New creates a new dashboard instance
func New(opts ...DashboardOption) *Dashboard {
	d := &Dashboard{
		refreshInterval: 60 * time.Second,
		sortBy:          "expiring",
		certificates:    []*models.Certificate{},
	}

	for _, opt := range opts {
		opt(d)
	}

	return d
}

// Run starts the dashboard
func (d *Dashboard) Run() error {
	// Initial fetch
	d.fetchCertificates()

	// Start TUI
	p := tea.NewProgram(d, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		return fmt.Errorf("failed to start dashboard: %w", err)
	}

	return nil
}

// Init initializes the dashboard component
func (d *Dashboard) Init() tea.Cmd {
	return nil
}

// Update handles dashboard updates
func (d *Dashboard) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			d.quitting = true
			return d, tea.Quit
		case "r":
			d.fetchCertificates()
			return nil
		case "s":
			// Cycle sort options
			switch d.sortBy {
			case "expiring":
				d.sortBy = "name"
			case "name":
				d.sortBy = "issuer"
			case "issuer":
				d.sortBy = "expiring"
			}
			d.sortCertificates()
			return nil
		}

	case time.Time:
		// Periodic refresh
		d.fetchCertificates()
	}
	return d, nil
}

// View renders the dashboard
func (d *Dashboard) View() string {
	var sb strings.Builder

	// Header
	sb.WriteString(d.renderHeader())

	// Status bar
	sb.WriteString(d.renderStatusBar())

	// Certificate list
	sb.WriteString(d.renderCertificateList())

	// Footer
	sb.WriteString(d.renderFooter())

	return sb.String()
}

// renderHeader renders the dashboard header
func (d *Dashboard) renderHeader() string {
	style := lipgloss.NewStyle().
		Foreground(lipgloss.Color("#00FF00")).
		Bold(true)

	title := style.Render(" CertWatch - TLS/SSL Certificate Monitor ")
	width := 80
	padding := (width - len(title)) / 2

	return strings.Repeat("─", width) + "\n" +
		strings.Repeat(" ", padding) + title + "\n" +
		strings.Repeat("─", width) + "\n"
}

// renderStatusBar renders the status bar
func (d *Dashboard) renderStatusBar() string {
	var sb strings.Builder

	// Count certificates by status
	ok := 0
	warning := 0
	critical := 0
	errorCount := 0

	for _, cert := range d.certificates {
		if cert.Error != "" {
			errorCount++
		} else if cert.DaysUntilExpiry <= 7 {
			critical++
		} else if cert.DaysUntilExpiry <= 30 {
			warning++
		} else {
			ok++
		}
	}

	sb.WriteString(fmt.Sprintf("\n  Total: %d | ", len(d.certificates)))
	sb.WriteString(fmt.Sprintf("🟢 OK: %d | ", ok))
	sb.WriteString(fmt.Sprintf("🟡 Warning: %d | ", warning))
	sb.WriteString(fmt.Sprintf("🔴 Critical: %d", critical))
	if errorCount > 0 {
		sb.WriteString(fmt.Sprintf(" | ❌ Errors: %d", errorCount))
	}
	sb.WriteString(fmt.Sprintf(" | Sorted by: %s\n", d.sortBy))

	if d.fetchError != nil {
		sb.WriteString(fmt.Sprintf("  ⚠️  Last fetch error: %v\n", d.fetchError))
	}

	sb.WriteString("\n")
	return sb.String()
}

// renderCertificateList renders the certificate list
func (d *Dashboard) renderCertificateList() string {
	var sb strings.Builder

	// Table header
	sb.WriteString(fmt.Sprintf("  %-30s %-15s %-12s %-10s %s\n",
		"HOST",
		"ISSUER",
		"EXPIRES",
		"DAYS",
		"STATUS"))
	sb.WriteString("  " + strings.Repeat("─", 78) + "\n")

	if len(d.certificates) == 0 {
		sb.WriteString("  No certificates to display.\n")
		sb.WriteString("  Press [r] to refresh or configure targets in config.yaml\n")
		return sb.String()
	}

	// Table rows
	for _, cert := range d.certificates {
		// Truncate long hostnames
		host := fmt.Sprintf("%s:%d", cert.Host, cert.Port)
		if len(host) > 30 {
			host = host[:27] + "..."
		}

		// Truncate issuer
		issuer := cert.Issuer
		if len(issuer) > 15 {
			issuer = issuer[:12] + "..."
		}

		expires := cert.NotAfter.Format("2006-01-02")
		days := fmt.Sprintf("%d", cert.DaysUntilExpiry)

		// Determine status and color
		var status, statusColor string
		if cert.Error != "" {
			status = "ERROR"
			statusColor = "\033[31m" // Red
		} else if cert.DaysUntilExpiry <= 7 {
			status = "CRITICAL"
			statusColor = "\033[31m" // Red
		} else if cert.DaysUntilExpiry <= 30 {
			status = "WARNING"
			statusColor = "\033[33m" // Yellow
		} else {
			status = "OK"
			statusColor = "\033[32m" // Green
		}

		reset := "\033[0m"
		sb.WriteString(fmt.Sprintf("  %-30s %-15s %-12s %-10s %s%s%s\n",
			host,
			issuer,
			expires,
			days,
			statusColor,
			status,
			reset))
	}

	return sb.String()
}

// renderFooter renders the dashboard footer
func (d *Dashboard) renderFooter() string {
	return "\n" +
		strings.Repeat("─", 80) + "\n" +
		"  [q] Quit  [r] Refresh  [s] Cycle sort order\n\n"
}

// fetchCertificates fetches certificate information for all configured targets
func (d *Dashboard) fetchCertificates() {
	// In a real implementation, this would read from config
	// For now, we'll fetch from a store or check default targets
	d.sortCertificates()
}

// sortCertificates sorts the certificate list based on current sort setting
func (d *Dashboard) sortCertificates() {
	switch d.sortBy {
	case "expiring":
		sort.Slice(d.certificates, func(i, j int) bool {
			// Errors go to the top
			if d.certificates[i].Error != "" && d.certificates[j].Error == "" {
				return true
			}
			if d.certificates[i].Error == "" && d.certificates[j].Error != "" {
				return false
			}
			return d.certificates[i].DaysUntilExpiry < d.certificates[j].DaysUntilExpiry
		})
	case "name":
		sort.Slice(d.certificates, func(i, j int) bool {
			return d.certificates[i].Host < d.certificates[j].Host
		})
	case "issuer":
		sort.Slice(d.certificates, func(i, j int) bool {
			return d.certificates[i].Issuer < d.certificates[j].Issuer
		})
	}
}
