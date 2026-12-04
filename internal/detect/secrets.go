package detect

// DefaultSecretDetectors returns the built-in set of secret detectors.
func DefaultSecretDetectors() []*RegexDetector {
	return []*RegexDetector{
		// AWS Access Key ID
		NewRegexDetector("aws_access_key", TypeSecret,
			`(?:^|[^A-Za-z0-9])(AKIA[0-9A-Z]{16})(?:[^A-Za-z0-9]|$)`),

		// AWS Secret Access Key (in assignments)
		NewRegexDetector("aws_secret_key", TypeSecret,
			`(?i)(?:aws[_\-]?secret[_\-]?access[_\-]?key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`),

		// Generic API key assignments
		NewRegexDetector("generic_api_key", TypeSecret,
			`(?i)(?:api[_\-]?key|apikey|secret[_\-]?key|access[_\-]?token)\s*[:=]\s*['"]?([A-Za-z0-9_\-]{20,})['"]?`),

		// OpenAI API key
		NewRegexDetector("openai_key", TypeSecret,
			`sk-[A-Za-z0-9]{20,}`),

		// GitHub personal access token
		NewRegexDetector("github_pat", TypeSecret,
			`ghp_[A-Za-z0-9]{36}`),

		// GitHub OAuth token
		NewRegexDetector("github_oauth", TypeSecret,
			`gho_[A-Za-z0-9]{36}`),

		// GitLab personal access token
		NewRegexDetector("gitlab_pat", TypeSecret,
			`glpat-[A-Za-z0-9\-]{20,}`),

		// Slack bot/user tokens
		NewRegexDetector("slack_token", TypeSecret,
			`xox[bprs]-[A-Za-z0-9\-]{10,}`),

		// JWT (three base64url segments)
		NewRegexDetector("jwt", TypeSecret,
			`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),

		// Private key blocks (PEM)
		NewRegexDetector("private_key", TypeSecret,
			`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),

		// Stripe API key
		NewRegexDetector("stripe_key", TypeSecret,
			`(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{20,}`),

		// Generic long hex secret (e.g., 64-char hex string in assignment)
		NewRegexDetector("hex_secret", TypeSecret,
			`(?i)(?:secret|token|password|key)\s*[:=]\s*['"]?([a-f0-9]{64})['"]?`),
	}
}
