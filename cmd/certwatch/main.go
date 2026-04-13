// Package main is the entry point for certwatch.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/chensu1234/certwatch/internal/alerter"
	"github.com/chensu1234/certwatch/internal/checker"
	"github.com/chensu1234/certwatch/internal/config"
)

const (
	version     = "1.1.0"
	programName = "certwatch"
)

var (
	configPath   string
	checkInterval int
	warningDays  int
	criticalDays int
	slackWebhook string
	webhookURL   string
	outputFormat string
	showVersion  bool
)

func init() {
	flag.StringVar(&configPath, "c", "./config/config.yaml", "Configuration file path")
	flag.StringVar(&configPath, "config", "./config/config.yaml", "Configuration file path")
	flag.IntVar(&checkInterval, "i", 0, "Check interval in seconds (daemon mode)")
	flag.IntVar(&checkInterval, "interval", 0, "Check interval in seconds (daemon mode)")
	flag.IntVar(&warningDays, "w", 0, "Warning threshold in days")
	flag.IntVar(&warningDays, "warning", 0, "Warning threshold in days")
	flag.IntVar(&criticalDays, "W", 0, "Critical threshold in days")
	flag.IntVar(&criticalDays, "critical", 0, "Critical threshold in days")
	flag.StringVar(&slackWebhook, "slack", "", "Slack webhook URL")
	flag.StringVar(&webhookURL, "webhook", "", "Custom webhook URL")
	flag.StringVar(&outputFormat, "o", "text", "Output format (text/json)")
	flag.StringVar(&outputFormat, "output", "text", "Output format (text/json)")
	flag.BoolVar(&showVersion, "v", false, "Show version")
	flag.BoolVar(&showVersion, "version", false, "Show version")
}

func main() {
	flag.Parse()

	if showVersion {
		fmt.Printf("%s v%s\n", programName, version)
		return
	}

	// Load configuration
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// Override config with command-line flags
	if warningDays > 0 {
		for i := range cfg.Targets {
			cfg.Targets[i].WarningDays = warningDays
		}
	}
	if criticalDays > 0 {
		for i := range cfg.Targets {
			cfg.Targets[i].CriticalDays = criticalDays
		}
	}
	if checkInterval > 0 {
		cfg.CheckInterval = checkInterval
	}
	if slackWebhook != "" {
		cfg.Alerts.Slack.Enabled = true
		cfg.Alerts.Slack.WebhookURL = slackWebhook
	}
	if webhookURL != "" {
		cfg.Alerts.Webhook.Enabled = true
		cfg.Alerts.Webhook.URL = webhookURL
	}

	// Parse subcommand
	args := flag.Args()
	if len(args) == 0 {
		args = []string{"check"}
	}

	switch args[0] {
	case "check":
		runCheck(cfg)
	case "daemon":
		runDaemon(cfg)
	case "help":
		printHelp()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", args[0])
		printHelp()
		os.Exit(1)
	}
}

// runCheck performs a single certificate check.
func runCheck(cfg *config.Config) {
	// Header
	fmt.Printf("\n🔐 %s - SSL Certificate Monitor\n", strings.ToUpper(programName))
	fmt.Println("======================================\n")

	// Check all certificates
	certs, err := checker.CheckAll(cfg.Targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Check failed: %v\n", err)
	}

	// Initialize alerter if needed
	var alertMgr *alerter.Manager
	if cfg.HasAlerts() {
		alertMgr = alerter.NewManager(cfg)
	}

	// Output results
	hasIssues := false
	for _, cert := range certs {
		hasIssues = hasIssues || cert.Status != checker.StatusOK

		if outputFormat == "json" {
			printJSON(cert)
		} else {
			printText(cert)
		}

		// Send alert if needed
		if alertMgr != nil && cert.Status != checker.StatusOK {
			alertMgr.Send(cert)
		}
	}

	// Summary
	if outputFormat != "json" {
		fmt.Println()
		if hasIssues {
			fmt.Println("⚠️  Some certificates need attention")
		} else {
			fmt.Println("✅ All certificates are valid")
		}
	}
}

// runDaemon runs the monitoring loop continuously.
func runDaemon(cfg *config.Config) {
	fmt.Printf("\n🔐 %s - SSL Certificate Monitor (Daemon Mode)\n", strings.ToUpper(programName))
	fmt.Printf("⏰ Checking every %d seconds\n\n", cfg.CheckInterval)

	alertMgr := alerter.NewManager(cfg)

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(time.Duration(cfg.CheckInterval) * time.Second)
	defer ticker.Stop()

	// Run immediately on start
	runDaemonCheck(cfg, alertMgr)

	for {
		select {
		case <-ticker.C:
			runDaemonCheck(cfg, alertMgr)
		case <-sigChan:
			fmt.Println("\n👋 Shutting down...")
			return
		}
	}
}

// runDaemonCheck performs a check and sends alerts in daemon mode.
func runDaemonCheck(cfg *config.Config, alertMgr *alerter.Manager) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	fmt.Printf("[%s] Checking %d targets...\n", timestamp, len(cfg.Targets))

	certs, _ := checker.CheckAll(cfg.Targets)
	issues := 0
	for _, cert := range certs {
		if cert.Status != checker.StatusOK {
			issues++
			if alertMgr.HasChannels() {
				alertMgr.Send(cert)
			}
		}
	}

	if issues > 0 {
		fmt.Printf("   ⚠️  Found %d certificate(s) needing attention\n", issues)
	} else {
		fmt.Printf("   ✅ All %d certificates OK\n", len(certs))
	}
}

// printText prints certificate info in text format.
func printText(cert *checker.Certificate) {
	// Status icon and color
	icon := "✓"
	statusStr := "\033[32mOK\033[0m" // green
	switch cert.Status {
	case checker.StatusWarning:
		icon = "⚠"
		statusStr = "\033[33mWARNING\033[0m" // yellow
	case checker.StatusCritical:
		icon = "❌"
		statusStr = "\033[31mCRITICAL\033[0m" // red
	case checker.StatusError:
		icon = "❌"
		statusStr = "\033[31mERROR\033[0m" // red
	}

	fmt.Printf("%s %s:%d\n", icon, cert.Host, cert.Port)
	if cert.Status != checker.StatusError {
		fmt.Printf("  ├─ Issuer:     %s\n", cert.Issuer)
		fmt.Printf("  ├─ Subject:    %s\n", cert.Subject)
		fmt.Printf("  ├─ Valid From: %s\n", cert.ValidFrom.Format("2006-01-02 15:04:05")+" +0000 UTC")
		fmt.Printf("  ├─ Valid Until: %s\n", cert.ValidUntil.Format("2006-01-02 15:04:05")+" +0000 UTC")
	}
	fmt.Printf("  └─ Days Left:  %d days (%s)\n", cert.DaysLeft, statusStr)
	fmt.Println()
}

// printJSON prints certificate info in JSON format.
func printJSON(cert *checker.Certificate) {
	data, _ := json.MarshalIndent(cert, "", "  ")
	fmt.Println(string(data))
}

// printHelp displays usage information.
func printHelp() {
	fmt.Printf(`
🔐 %s - SSL Certificate Monitor v%s

Usage: %s [command] [options]

Commands:
  check    Check certificates once (default)
  daemon   Run continuously as a daemon
  help     Show this help message

Options:
  -c, --config <path>     Configuration file path (default: ./config/config.yaml)
  -i, --interval <secs>   Check interval in daemon mode (default: 3600)
  -w, --warning <days>    Warning threshold in days (default: from config)
  -W, --critical <days>   Critical threshold in days (default: from config)
  --slack <url>           Slack webhook URL for alerts
  --webhook <url>         Custom webhook URL for alerts
  -o, --output <format>   Output format: text or json (default: text)
  -v, --version           Show version
  -h, --help              Show this help

Examples:
  %s check                          # Check with default config
  %s check -c /path/to/config.yaml # Use custom config
  %s daemon -i 3600                 # Run as daemon, check hourly
  %s check --slack "https://..."    # Send alerts to Slack
  %s check -o json                  # Output as JSON

For more information, see: https://github.com/chensu1234/certwatch
`, programName, version, programName, programName, programName, programName, programName, programName)
}
