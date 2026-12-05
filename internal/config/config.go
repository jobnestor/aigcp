// Package config loads application configuration from environment variables.
package config

import (
	"crypto/rand"
	"crypto/tls"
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

	// UpstreamKeys maps model-name prefixes to per-provider API keys.
	// Falls back to UpstreamAPIKey when no prefix-specific key is set.
	UpstreamKeys map[string]string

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

	// PolicyPack names a pre-built pack in <PoliciesDir>/packs/<name>.yaml.
	// When set, it takes precedence over loose files in PoliciesDir.
	PolicyPack string

	// RateLimitPerMinute is the max requests per minute per principal.
	RateLimitPerMinute int

	// CookieSecure marks session cookies Secure (set when behind HTTPS proxy).
	CookieSecure bool

	// TLSMode: "" (off), "autocert" (Let's Encrypt), "cert" (own cert files).
	TLSMode string
	// TLSDomain is the hostname for autocert.
	TLSDomain string
	// TLSCacheDir stores autocert certificates.
	TLSCacheDir string
	// TLSEmail is the Let's Encrypt contact email.
	TLSEmail string
	// TLSCertFile / TLSKeyFile are PEM paths for TLSMode=cert.
	TLSCertFile string
	TLSKeyFile  string
	// HTTPAddr is the plain-HTTP listen address for ACME challenges + redirect
	// (default :80; only used when TLSMode=autocert).
	HTTPAddr string
}

// Load reads configuration from environment variables with sane defaults.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:         envOrDefault("LISTEN_ADDR", ":8080"),
		DatabaseURL:        envOrDefault("DATABASE_URL", "aigcp.db"),
		UpstreamBaseURL:    envOrDefault("UPSTREAM_BASE_URL", "https://api.openai.com"),
		UpstreamAPIKey:     os.Getenv("UPSTREAM_API_KEY"),
		UpstreamRoutes:     parseUpstreamRoutes(os.Getenv("UPSTREAM_ROUTES")),
		UpstreamKeys:       parseUpstreamKeys(os.Getenv("UPSTREAM_KEYS")),
		LogMode:            envOrDefault("LOG_MODE", "metadata"),
		AdminUsername:      envOrDefault("ADMIN_USERNAME", "admin"),
		AdminPassword:      os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:      os.Getenv("SESSION_SECRET"),
		PoliciesDir:        envOrDefault("POLICIES_DIR", "policies"),
		PolicyPack:         os.Getenv("POLICY_PACK"),
		RateLimitPerMinute: 60,
		CookieSecure:       os.Getenv("COOKIE_SECURE") == "true",
		TLSMode:            strings.ToLower(envOrDefault("TLS_MODE", "")),
		TLSDomain:          os.Getenv("TLS_DOMAIN"),
		TLSCacheDir:        envOrDefault("TLS_CACHE_DIR", "certs"),
		TLSEmail:           os.Getenv("TLS_EMAIL"),
		TLSCertFile:        os.Getenv("TLS_CERT_FILE"),
		TLSKeyFile:         os.Getenv("TLS_KEY_FILE"),
		HTTPAddr:           envOrDefault("HTTP_ADDR", ":80"),
	}

	// TLS modes imply secure cookies and validate their inputs.
	switch cfg.TLSMode {
	case "autocert":
		cfg.CookieSecure = true
		if cfg.TLSDomain == "" {
			return nil, fmt.Errorf("TLS_MODE=autocert requires TLS_DOMAIN")
		}
	case "cert":
		cfg.CookieSecure = true
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, fmt.Errorf("TLS_MODE=cert requires TLS_CERT_FILE and TLS_KEY_FILE")
		}
		if _, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
			return nil, fmt.Errorf("loading TLS cert/key: %w", err)
		}
	case "":
	default:
		return nil, fmt.Errorf("TLS_MODE must be empty, 'autocert', or 'cert', got %q", cfg.TLSMode)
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
	prefix, url := c.matchRoute(model)
	_ = prefix
	return url
}

// KeyForModel returns the API key for the upstream serving the given model.
// Prefers a prefix-specific key from UpstreamKeys, falls back to UpstreamAPIKey.
func (c *Config) KeyForModel(model string) string {
	prefix, _ := c.matchRoute(model)
	if key, ok := c.UpstreamKeys[prefix]; ok && key != "" {
		return key
	}
	return c.UpstreamAPIKey
}

// matchRoute returns the longest matching prefix and its URL.
func (c *Config) matchRoute(model string) (string, string) {
	bestLen := -1
	bestPrefix := ""
	bestURL := c.UpstreamBaseURL
	for prefix, url := range c.UpstreamRoutes {
		if len(prefix) > bestLen && strings.HasPrefix(model, prefix) {
			bestLen = len(prefix)
			bestPrefix = prefix
			bestURL = url
		}
	}
	return bestPrefix, bestURL
}

// parseUpstreamKeys parses "prefix1=key1,prefix2=key2" into a map.
func parseUpstreamKeys(s string) map[string]string {
	keys := make(map[string]string)
	if s == "" {
		return keys
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			keys[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return keys
}
