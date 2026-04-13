// Package config handles configuration loading and validation.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config represents the application configuration structure.
type Config struct {
	Targets      []Target `yaml:"targets"`
	Alerts       Alerts   `yaml:"alerts"`
	CheckInterval int      `yaml:"check_interval"`
	Log          LogConfig `yaml:"log"`
}

// Target defines a single certificate monitoring target.
type Target struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	WarningDays  int    `yaml:"warning_days"`
	CriticalDays int    `yaml:"critical_days"`
}

// Alerts defines alert channel configurations.
type Alerts struct {
	Email   EmailConfig   `yaml:"email"`
	Slack   SlackConfig   `yaml:"slack"`
	Webhook WebhookConfig `yaml:"webhook"`
}

// EmailConfig holds SMTP email notification settings.
type EmailConfig struct {
	Enabled  bool   `yaml:"enabled"`
	SMTPHost string `yaml:"smtp_host"`
	SMTPPort int    `yaml:"smtp_port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
	To       []string `yaml:"to"`
}

// SlackConfig holds Slack webhook notification settings.
type SlackConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
}

// WebhookConfig holds generic webhook notification settings.
type WebhookConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
	Method  string `yaml:"method"`
}

// LogConfig holds logging configuration.
type LogConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

// Load reads and parses a YAML configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	// Apply defaults
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = 3600
	}
	for i := range cfg.Targets {
		if cfg.Targets[i].Port == 0 {
			cfg.Targets[i].Port = 443
		}
		if cfg.Targets[i].WarningDays == 0 {
			cfg.Targets[i].WarningDays = 30
		}
		if cfg.Targets[i].CriticalDays == 0 {
			cfg.Targets[i].CriticalDays = 7
		}
	}
	if cfg.Log.Level == "" {
		cfg.Log.Level = "info"
	}
	if cfg.Log.File == "" {
		cfg.Log.File = "./log/certwatch.log"
	}

	return &cfg, nil
}

// HasAlerts returns true if any alert channel is configured.
func (c *Config) HasAlerts() bool {
	return c.Alerts.Email.Enabled || c.Alerts.Slack.Enabled || c.Alerts.Webhook.Enabled
}
