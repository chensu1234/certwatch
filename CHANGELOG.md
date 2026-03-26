# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-03-26

### Added
- Initial release
- Certificate expiration monitoring for HTTPS and other TLS services
- Multi-channel alerting (Email, Webhook, Slack, Discord, Telegram, PagerDuty)
- Interactive terminal dashboard
- Configuration via YAML with environment variable support
- JSON/CSV/Table export formats
- Configurable alert thresholds per certificate
- Background daemon mode for continuous monitoring
- Shell completion support (bash, zsh, fish, PowerShell)
- Certificate details: issuer, subject, SANs, signature algorithm, fingerprint
- Connection error alerting
- Certificate state persistence with automatic backup

### Features
- 🌐 Support for monitoring HTTPS, SMTPS, IMAPS, POP3S, and custom ports
- 🔔 Built-in integrations with popular alerting services
- 📊 Clean terminal dashboard with real-time status
- ⚙️ Flexible configuration with sensible defaults
- 🔒 TLS certificate verification with skip option for internal certs
- 📋 Export capabilities for integration with external tools

### Supported Platforms
- Linux (amd64, arm64)
- macOS (amd64, arm64)
- Windows (amd64)

### Installation Methods
- Homebrew tap (macOS/Linux)
- Direct binary download
- Build from source with Go 1.21+
- Scoop (Windows)
