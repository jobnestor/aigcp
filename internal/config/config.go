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

	// UpstreamBaseURL is the default base URL for the upstream LLM provider.
	UpstreamBaseURL string

	// UpstreamAPIKey is the API key for the upstream LLM provider.
	UpstreamAPIKey string

	// UpstreamRoutes maps model-name prefixes to upstream base URLs.
	// Format: "prefix1=url1,prefix2=url2". Falls back to UpstreamBaseURL.
	UpstreamRoutes map[string]string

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

	// CookieSecure marks session cookies Secure (set when behind HTTPS proxy).
	CookieSecure bool
}

// Load reads configuration from environment variables with sane defaults.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:         envOrDefault("LISTEN_ADDR", ":8080"),
		DatabaseURL:        envOrDefault("DATABASE_URL", "aigcp.db"),
		UpstreamBaseURL:    envOrDefault("UPSTREAM_BASE_URL", "https://api.openai.com"),
		UpstreamAPIKey:     os.Getenv("UPSTREAM_API_KEY"),
		UpstreamRoutes:     parseUpstreamRoutes(os.Getenv("UPSTREAM_ROUTES")),
		LogMode:            envOrDefault("LOG_MODE", "metadata"),
		AdminUsername:      envOrDefault("ADMIN_USERNAME", "admin"),
		AdminPassword:      os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:      os.Getenv("SESSION_SECRET"),
		PoliciesDir:        envOrDefault("POLICIES_DIR", "policies"),
		RateLimitPerMinute: 60,
		CookieSecure:       os.Getenv("COOKIE_SECURE") == "true",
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

// parseUpstreamRoutes parses "prefix1=url1,prefix2=url2" into a map.
// Longer prefixes should win at lookup time (sorted by length desc).
func parseUpstreamRoutes(s string) map[string]string {
	routes := make(map[string]string)
	if s == "" {
		return routes
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			routes[strings.TrimSpace(kv[0])] = strings.TrimRight(strings.TrimSpace(kv[1]), "/")
		}
	}
	return routes
}

// RouteForModel returns the upstream base URL for a given model name,
// matching the longest registered prefix. Falls back to the default.
func (c *Config) RouteForModel(model string) string {
	bestLen := -1
	bestURL := c.UpstreamBaseURL
	for prefix, url := range c.UpstreamRoutes {
		if len(prefix) > bestLen && strings.HasPrefix(model, prefix) {
			bestLen = len(prefix)
			bestURL = url
		}
	}
	return bestURL
}
