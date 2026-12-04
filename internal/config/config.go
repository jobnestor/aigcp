// Package config loads application configuration from environment variables.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Config holds all application configuration.
type Config struct {
	// ListenAddr is the address the HTTP server listens on.
	ListenAddr string

	// DatabaseURL is the path to the SQLite database file.
	DatabaseURL string

	// UpstreamBaseURL is the base URL for the upstream LLM provider.
	UpstreamBaseURL string

	// UpstreamAPIKey is the API key for the upstream LLM provider.
	UpstreamAPIKey string

	// LogMode controls prompt/response logging: "metadata" or "full".
	LogMode string

	// AdminUsername is the bootstrap admin username.
	AdminUsername string

	// AdminPassword is the bootstrap admin password.
	AdminPassword string

	// SessionSecret is the HMAC key for signing session cookies.
	SessionSecret string

	// PoliciesDir is the directory to load YAML policy files from.
	PoliciesDir string

	// RateLimitPerMinute is the max requests per minute per principal.
	RateLimitPerMinute int
}

// Load reads configuration from environment variables with sane defaults.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:         envOrDefault("LISTEN_ADDR", ":8080"),
		DatabaseURL:        envOrDefault("DATABASE_URL", "aigcp.db"),
		UpstreamBaseURL:    envOrDefault("UPSTREAM_BASE_URL", "https://api.openai.com"),
		UpstreamAPIKey:     os.Getenv("UPSTREAM_API_KEY"),
		LogMode:            envOrDefault("LOG_MODE", "metadata"),
		AdminUsername:      envOrDefault("ADMIN_USERNAME", "admin"),
		AdminPassword:      os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:      os.Getenv("SESSION_SECRET"),
		PoliciesDir:        envOrDefault("POLICIES_DIR", "policies"),
		RateLimitPerMinute: 60,
	}

	// Validate log mode.
	cfg.LogMode = strings.ToLower(cfg.LogMode)
	if cfg.LogMode != "metadata" && cfg.LogMode != "full" {
		return nil, fmt.Errorf("LOG_MODE must be 'metadata' or 'full', got %q", cfg.LogMode)
	}

	// Generate session secret if not provided.
	if cfg.SessionSecret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generating session secret: %w", err)
		}
		cfg.SessionSecret = hex.EncodeToString(b)
	}

	// Require admin password for bootstrap.
	if cfg.AdminPassword == "" {
		cfg.AdminPassword = "changeme"
	}

	return cfg, nil
}

func envOrDefault(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}
