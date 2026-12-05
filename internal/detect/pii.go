package detect

// DefaultPIIDetectors returns the built-in set of PII detectors.
func DefaultPIIDetectors() []*RegexDetector {
	return []*RegexDetector{
		// Email address
		NewRegexDetector("email", TypePII,
			`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`),

		// Phone numbers (US and international formats, with or without spaces)
		NewRegexDetector("phone", TypePII,
			// US format: +1 234 567 8901, (234) 567-8901, 234-567-8901
			`\+?1?[\s\-.]?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}`,
			// Compact international: +1234567890
			`\+[1-9]\d{6,14}`,
			// Spaced international: +47 123 45 678, +47 12 34 56 78
			`\+[1-9]\d{0,2}(?:[\s\-.]\d{2,4}){2,5}`),

		// US Social Security Number
		NewRegexDetector("national_id", TypePII,
			`\b\d{3}-\d{2}-\d{4}\b`),

		// US-style street address
		NewRegexDetector("address", TypePII,
			`(?i)\b\d{1,5}\s+\w+\s+(?:street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr|lane|ln|court|ct|way|place|pl)\b`),
	}
}
