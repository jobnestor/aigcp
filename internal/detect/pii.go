package detect

// DefaultPIIDetectors returns the built-in set of PII detectors.
func DefaultPIIDetectors() []*RegexDetector {
	return []*RegexDetector{
		// Email address
		NewRegexDetector("email", TypePII,
			`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`),

		// Phone numbers (international and US formats)
		NewRegexDetector("phone", TypePII,
			// International format: +1234567890 or +1 234 567 8901
			`\+?1?[\s\-.]?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}`,
			// Compact international
			`\+[1-9]\d{6,14}`),

		// US Social Security Number
		NewRegexDetector("national_id", TypePII,
			`\b\d{3}-\d{2}-\d{4}\b`),

		// US-style street address
		NewRegexDetector("address", TypePII,
			`(?i)\b\d{1,5}\s+\w+\s+(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|court|ct|way|place|pl)\b`),
	}
}
