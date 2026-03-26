// Package config handles configuration loading and management for CertWatch
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config represents the application configuration
type Config struct {
	// Global settings
	CheckInterval string `yaml:"check_interval"` // Parsed as duration
	LogLevel      string `yaml:"log_level"`
	LogFile       string `yaml:"log_file"`
	ConfigFile    string `yaml:"-"`

	// Alert thresholds
	Thresholds ThresholdsConfig `yaml:"thresholds"`

	// Alert channels
	Alerts AlertsConfig `yaml:"alerts"`

	// Monitored targets
	Targets []TargetConfig `yaml:"targets"`

	// Store settings
	StorePath_  string `yaml:"store_path"`
	StoreType_  string `yaml:"store_type"`
}

// ThresholdsConfig holds alert threshold settings
type ThresholdsConfig struct {
	Critical int `yaml:"critical"` // Days before expiration for critical alert
	Warning  int `yaml:"warning"`   // Days before expiration for warning alert
}

// AlertsConfig holds alert channel settings
type AlertsConfig struct {
	Email   EmailConfig   `yaml:"email"`
	Webhook WebhookConfig `yaml:"webhook"`
	Slack   SlackConfig   `yaml:"slack"`
	Discord DiscordConfig `yaml:"discord"`
	Telegram TelegramConfig `yaml:"telegram"`
	PagerDuty PagerDutyConfig `yaml:"pagerduty"`
}

// EmailConfig holds email alert settings
type EmailConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Host     string `yaml:"smtp_host"`
	Port     int    `yaml:"smtp_port"`
	User     string `yaml:"smtp_user"`
	Password string `yaml:"smtp_password"`
	From     string `yaml:"from"`
	To       []string `yaml:"to"`
}

// WebhookConfig holds webhook alert settings
type WebhookConfig struct {
	Enabled bool              `yaml:"enabled"`
	URL     string            `yaml:"url"`
	Method  string            `yaml:"method"`
	Headers map[string]string `yaml:"headers"`
}

// SlackConfig holds Slack alert settings
type SlackConfig struct {
	Enabled   bool   `yaml:"enabled"`
	WebHookURL string `yaml:"webhook_url"`
	Channel   string `yaml:"channel"`
	Username  string `yaml:"username"`
}

// DiscordConfig holds Discord alert settings
type DiscordConfig struct {
	Enabled   bool   `yaml:"enabled"`
	WebHookURL string `yaml:"webhook_url"`
}

// TelegramConfig holds Telegram alert settings
type TelegramConfig struct {
	Enabled bool   `yaml:"enabled"`
	Token   string `yaml:"bot_token"`
	ChatID  string `yaml:"chat_id"`
}

// PagerDutyConfig holds PagerDuty alert settings
type PagerDutyConfig struct {
	Enabled bool   `yaml:"enabled"`
	Key     string `yaml:"integration_key"`
}

// TargetConfig holds individual certificate monitoring target settings
type TargetConfig struct {
	Name         string `yaml:"name"`
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	CriticalDays int   `yaml:"critical_threshold_days"`
	WarningDays  int   `yaml:"warning_threshold_days"`
	AlertOnError bool  `yaml:"alert_on_connection_error"`
	SkipVerify   bool  `yaml:"skip_verify"`
	Timeout      int   `yaml:"timeout_seconds"`
}

// Default returns a Config with sensible defaults
func Default() Config {
	return Config{
		CheckInterval: "24h",
		LogLevel:      "info",
		LogFile:       "",
		Thresholds: ThresholdsConfig{
			Critical: 7,
			Warning:  30,
		},
		Alerts: AlertsConfig{
			Email: EmailConfig{
				Port: 587,
			},
			Webhook: WebhookConfig{
				Method: "POST",
			},
			Slack: SlackConfig{
				Username: "CertWatch",
			},
		},
		Targets: []TargetConfig{},
		StorePath_:  "~/.config/certwatch/certs.json",
		StoreType_:  "file",
	}
}

// Load loads configuration from a YAML file
func Load(configPath string) (Config, error) {
	cfg := Default()

	// Determine config file path
	if configPath == "" {
		configPath = getDefaultConfigPath()
	}

	// Check if file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return cfg, fmt.Errorf("config file not found: %s", configPath)
	}

	// Read config file
	data, err := os.ReadFile(configPath)
	if err != nil {
		return cfg, fmt.Errorf("failed to read config file: %w", err)
	}

	// Expand environment variables
	content := expandEnv(string(data))

	// Parse YAML
	if err := parseYAML(content, &cfg); err != nil {
		return cfg, fmt.Errorf("failed to parse config: %w", err)
	}

	// Override from environment variables for sensitive data
	overrideFromEnv(&cfg)

	cfg.ConfigFile = configPath
	return cfg, nil
}

// getDefaultConfigPath returns the default configuration file path
func getDefaultConfigPath() string {
	// Check common locations
	locations := []string{
		"./config/config.yaml",
		"~/.config/certwatch/config.yaml",
		"/etc/certwatch/config.yaml",
	}

	for _, loc := range locations {
		expanded := expandPath(loc)
		if _, err := os.Stat(expanded); err == nil {
			return expanded
		}
	}

	return expandPath("~/.config/certwatch/config.yaml")
}

// expandPath expands ~ to home directory
func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		if home != "" {
			return filepath.Join(home, path[2:])
		}
	}
	return os.ExpandEnv(path)
}

// expandEnv expands ${VAR} patterns with environment variables
func expandEnv(content string) string {
	return os.Expand(content, func(key string) string {
		return os.Getenv(key)
	})
}

// overrideFromEnv overrides sensitive config values from environment variables
func overrideFromEnv(cfg *Config) {
	// SMTP password
	if val := os.Getenv("SMTP_PASSWORD"); val != "" {
		cfg.Alerts.Email.Password = val
	}

	// Webhook token
	if val := os.Getenv("WEBHOOK_TOKEN"); val != "" {
		if cfg.Alerts.Webhook.Headers == nil {
			cfg.Alerts.Webhook.Headers = make(map[string]string)
		}
		cfg.Alerts.Webhook.Headers["Authorization"] = "Bearer " + val
	}

	// Slack webhook URL
	if val := os.Getenv("SLACK_WEBHOOK_URL"); val != "" {
		cfg.Alerts.Slack.WebHookURL = val
	}

	// Discord webhook URL
	if val := os.Getenv("DISCORD_WEBHOOK_URL"); val != "" {
		cfg.Alerts.Discord.WebHookURL = val
	}

	// Telegram
	if val := os.Getenv("TELEGRAM_BOT_TOKEN"); val != "" {
		cfg.Alerts.Telegram.Token = val
	}
	if val := os.Getenv("TELEGRAM_CHAT_ID"); val != "" {
		cfg.Alerts.Telegram.ChatID = val
	}

	// PagerDuty
	if val := os.Getenv("PAGERDUTY_KEY"); val != "" {
		cfg.Alerts.PagerDuty.Key = val
	}
}

// parseYAML parses YAML content into the config struct
// In production, use a proper YAML library like gopkg.in/yaml.v3
func parseYAML(content string, cfg *Config) error {
	v := viper.New()
	v.SetConfigType("yaml")

	if err := v.ReadConfig([]byte(content)); err != nil {
		return err
	}

	return v.Unmarshal(cfg)
}

// ParseCheckInterval parses the check interval string into a time.Duration
func (c *Config) ParseCheckInterval() (time.Duration, error) {
	return time.ParseDuration(c.CheckInterval)
}

// StorePath returns the resolved store path
func (c *Config) StorePath() string {
	return expandPath(c.StorePath_)
}

// GetThresholdsForTarget returns the threshold settings for a specific target
// If the target has custom thresholds, those are used; otherwise, defaults are returned
func (c *Config) GetThresholdsForTarget(target TargetConfig) (critical, warning int) {
	critical = c.Thresholds.Critical
	warning = c.Thresholds.Warning

	if target.CriticalDays > 0 {
		critical = target.CriticalDays
	}
	if target.WarningDays > 0 {
		warning = target.WarningDays
	}

	return critical, warning
}

// Validate validates the configuration and returns any errors
func (c *Config) Validate() error {
	var errors []string

	// Validate thresholds
	if c.Thresholds.Critical <= 0 {
		errors = append(errors, "thresholds.critical must be positive")
	}
	if c.Thresholds.Warning <= 0 {
		errors = append(errors, "thresholds.warning must be positive")
	}
	if c.Thresholds.Critical > c.Thresholds.Warning {
		errors = append(errors, "thresholds.critical must be <= thresholds.warning")
	}

	// Validate check interval
	if _, err := c.ParseCheckInterval(); err != nil {
		errors = append(errors, fmt.Sprintf("invalid check_interval: %v", err))
	}

	// Validate targets
	for i, target := range c.Targets {
		if target.Host == "" {
			errors = append(errors, fmt.Sprintf("target[%d]: host is required", i))
		}
		if target.Port <= 0 || target.Port > 65535 {
			errors = append(errors, fmt.Sprintf("target[%d]: invalid port %d", i, target.Port))
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("configuration errors:\n  - %s", strings.Join(errors, "\n  - "))
	}

	return nil
}

// HasAlertChannels returns true if any alert channel is enabled
func (c *Config) HasAlertChannels() bool {
	return c.Alerts.Email.Enabled ||
		c.Alerts.Webhook.Enabled ||
		c.Alerts.Slack.Enabled ||
		c.Alerts.Discord.Enabled ||
		c.Alerts.Telegram.Enabled ||
		c.Alerts.PagerDuty.Enabled
}
