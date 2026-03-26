# CertWatch

**TLS/SSL Certificate Expiration Monitor**

A lightweight, cross-platform certificate monitoring tool that tracks TLS/SSL certificate expiration dates across your infrastructure and sends alerts before they expire.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg)](https://golang.org/)
[![Build Status](https://img.shields.io/badge/Build-Passing-brightgreen.svg)](https://github.com)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-blue.svg)](https://github.com)

---

## ✨ Features

- **🌐 Multi-Protocol Support** — Monitor HTTPS, SMTPS, IMAPS, POP3S, and any TCP-based TLS service
- **🔔 Multi-Channel Alerts** — Email, Webhook, Slack, Discord, Telegram, and PagerDuty support
- **📊 Dashboard** — Clean terminal dashboard showing all monitored certificates at a glance
- **⚡ Configurable Thresholds** — Set custom warning and critical thresholds per certificate
- **🔄 Background Monitoring** — Run as a daemon with configurable check intervals
- **📋 JSON/CSV Export** — Export certificate data for integration with other tools
- **🔒 Certificate Details** — View issuer, subject, SANs, signature algorithm, and more
- **🌍 Internationalization** — Multi-language support for alert messages

---

## 🏃 Quick Start

### Installation

**macOS (Homebrew)**
```bash
brew tap your-org/tools
brew install certwatch
```

**Linux (Binary)**
```bash
curl -fsSL https://raw.githubusercontent.com/certwatch/certwatch/main/scripts/install.sh | bash
```

**From Source**
```bash
git clone https://github.com/certwatch/certwatch.git
cd certwatch
go build -o certwatch ./cmd/certwatch
sudo mv certwatch /usr/local/bin/
```

**Windows**
```powershell
# Download from releases page
# Or use Scoop:
scoop bucket add certwatch https://github.com/certwatch/certwatch
scoop install certwatch
```

### Basic Usage

```bash
# Check a single domain
certwatch check example.com

# Check with custom port
certwatch check mail.example.com:993

# Start interactive dashboard
certwatch dashboard

# Run with config file
certwatch monitor --config /path/to/config.yaml

# Export certificate info as JSON
certwatch export --format json

# One-shot check with alert
certwatch check --alert example.com
```

---

## ⚙️ Configuration

Create a `config.yaml` in your config directory (`~/.config/certwatch/config.yaml` or `./config/config.yaml`):

```yaml
# Global settings
check_interval: 24h          # How often to check certificates
log_level: info             # debug, info, warn, error
log_file: ./log/certwatch.log

# Alert thresholds (days before expiration)
thresholds:
  critical: 7                # Alert when cert expires within 7 days
  warning: 30                # Alert when cert expires within 30 days

# Alert channels
alerts:
  email:
    enabled: true
    smtp_host: smtp.gmail.com
    smtp_port: 587
    smtp_user: alerts@example.com
    smtp_password: "${SMTP_PASSWORD}"
    from: CertWatch <alerts@example.com>
    to:
      - ops-team@example.com

  webhook:
    enabled: true
    url: "https://hooks.example.com/cert-alerts"
    method: POST
    headers:
      Authorization: "Bearer ${WEBHOOK_TOKEN}"

  slack:
    enabled: false
    webhook_url: "${SLACK_WEBHOOK_URL}"
    channel: "#alerts"
    username: CertWatch

  discord:
    enabled: false
    webhook_url: "${DISCORD_WEBHOOK_URL}"

# Monitored targets
targets:
  - name: Production API
    host: api.example.com
    port: 443
    thresholds:
      critical: 14
      warning: 45

  - name: Mail Server
    host: mail.example.com
    port: 993
    alert_on_connection_error: true

  - name: Internal Service
    host: internal.local
    port: 8443
    skip_verify: true        # Skip TLS verification for internal certs
```

### Environment Variables

CertWatch supports environment variables in configuration using `${VAR_NAME}` syntax:

| Variable | Description |
|----------|-------------|
| `SMTP_PASSWORD` | SMTP authentication password |
| `WEBHOOK_TOKEN` | Webhook authorization token |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL |
| `DISCORD_WEBHOOK_URL` | Discord webhook URL |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token |
| `PAGERDUTY_KEY` | PagerDuty integration key |

---

## 📋 Command Reference

### Global Flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--config` | `-c` | `~/.config/certwatch/config.yaml` | Path to config file |
| `--log-level` | `-l` | `info` | Log level (debug, info, warn, error) |
| `--log-file` | | | Path to log file |
| `--help` | `-h` | | Show help |
| `--version` | `-v` | | Show version |

### Commands

#### `certwatch check <target>`

Check a single certificate.

| Flag | Short | Description |
|------|-------|-------------|
| `--port` | `-p` | Port number (default: 443) |
| `--timeout` | `-t` | Connection timeout in seconds (default: 10) |
| `--alert` | `-a` | Send alert if certificate is expiring |
| `--json` | | Output as JSON |

#### `certwatch dashboard`

Start the interactive TUI dashboard.

| Flag | Description |
|------|-------------|
| `--refresh` | Refresh interval in seconds (default: 60) |
| `--sort` | Sort by: expiring, name, issuer (default: expiring) |

#### `certwatch monitor`

Run as a background daemon.

| Flag | Description |
|------|-------------|
| `--config` | Config file path |
| `--daemon` | Run in daemon mode |

#### `certwatch export`

Export certificate data.

| Flag | Description |
|------|-------------|
| `--format` | Output format: json, csv, table (default: table) |
| `--output` | Output file (default: stdout) |

#### `certwatch serve`

Start the web API server.

| Flag | Description |
|------|-------------|
| `--port` | HTTP server port (default: 8080) |
| `--listen` | Listen address (default: 0.0.0.0) |

---

## 📁 Project Structure

```
certwatch/
├── bin/                      # Compiled binaries
│   └── .gitkeep
├── cmd/                      # Command entry points
│   └── certwatch/
│       └── main.go
├── config/                   # Configuration files
│   ├── config.yaml.example
│   └── .gitkeep
├── internal/                 # Internal packages
│   ├── checker/             # Certificate checking logic
│   │   └── checker.go
│   ├── config/              # Configuration loading
│   │   └── config.go
│   ├── alerts/             # Alert delivery
│   │   ├── alerts.go
│   │   ├── email.go
│   │   ├── webhook.go
│   │   ├── slack.go
│   │   └── discord.go
│   ├── dashboard/          # Terminal dashboard
│   │   └── dashboard.go
│   ├── store/              # Certificate state storage
│   │   └── store.go
│   └── models/             # Data models
│       └── certificate.go
├── log/                     # Log files
│   └── .gitkeep
├── scripts/                # Installation and utility scripts
│   └── install.sh
├── tests/                  # Test files
│   └── certwatch_test.go
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── go.mod
```

---

## 🔧 Development

```bash
# Clone the repository
git clone https://github.com/certwatch/certwatch.git
cd certwatch

# Install dependencies
go mod download

# Run tests
go test ./...

# Build
go build -o certwatch ./cmd/certwatch

# Run with development config
./certwatch monitor --config ./config/config.yaml.example
```

---

## 📝 CHANGELOG

See [CHANGELOG.md](CHANGELOG.md) for detailed version history.

---

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

---

## 🙏 Acknowledgments

- [Interpolating certspotter](https://github.com/sparkyman/certspotter) for inspiration
- [Go standard library](https://golang.org/pkg/crypto/tls/) for TLS support
- All contributors and issue reporters
