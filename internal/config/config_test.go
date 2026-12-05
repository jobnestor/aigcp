package config

import (
	"os"
	"testing"
)

func TestRouteForModel(t *testing.T) {
	os.Setenv("UPSTREAM_ROUTES", "claude=https://api.anthropic.com,gpt=https://api.openai.com")
	defer os.Unsetenv("UPSTREAM_ROUTES")
	cfg := &Config{
		UpstreamBaseURL: "https://default.example.com",
		UpstreamRoutes:  parseUpstreamRoutes(os.Getenv("UPSTREAM_ROUTES")),
	}
	if got := cfg.RouteForModel("claude-3-5-sonnet"); got != "https://api.anthropic.com" {
		t.Errorf("claude route: got %s", got)
	}
	if got := cfg.RouteForModel("gpt-4o"); got != "https://api.openai.com" {
		t.Errorf("gpt route: got %s", got)
	}
	if got := cfg.RouteForModel("llama-3"); got != "https://default.example.com" {
		t.Errorf("fallback route: got %s", got)
	}
}

func TestKeyForModel(t *testing.T) {
	cfg := &Config{
		UpstreamBaseURL: "https://default.example.com",
		UpstreamAPIKey:  "default-key",
		UpstreamRoutes:  map[string]string{"claude": "https://api.anthropic.com"},
		UpstreamKeys:    map[string]string{"claude": "anthropic-key"},
	}
	if got := cfg.KeyForModel("claude-3"); got != "anthropic-key" {
		t.Errorf("expected anthropic-key, got %s", got)
	}
	if got := cfg.KeyForModel("gpt-4"); got != "default-key" {
		t.Errorf("expected default-key fallback, got %s", got)
	}
}

func TestLongestPrefixWins(t *testing.T) {
	cfg := &Config{
		UpstreamBaseURL: "https://default.example.com",
		UpstreamRoutes: map[string]string{
			"gpt":    "https://openai.example.com",
			"gpt-4o": "https://openai-4o.example.com",
		},
	}
	if got := cfg.RouteForModel("gpt-4o-mini"); got != "https://openai-4o.example.com" {
		t.Errorf("longest prefix should win, got %s", got)
	}
	if got := cfg.RouteForModel("gpt-3.5"); got != "https://openai.example.com" {
		t.Errorf("shorter prefix match, got %s", got)
	}
}
