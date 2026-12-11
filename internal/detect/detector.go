// Package detect provides regex-based detection of secrets and PII in text.
package detect

import "regexp"

// DetectionType categorizes what was detected.
type DetectionType string

const (
	TypeSecret DetectionType = "secret"
	TypePII    DetectionType = "pii"
	TypeCanary DetectionType = "canary"
)

// Detection represents a single detected entity in text.
type Detection struct {
	Type  DetectionType `json:"type"`
	Name  string        `json:"name"`  // e.g., "aws_access_key", "email"
	Value string        `json:"value"` // the matched text
	Start int           `json:"start"` // byte offset in original text
	End   int           `json:"end"`   // byte offset end (exclusive)
}

// Detector finds sensitive content in text.
type Detector interface {
	// Name returns the detector identifier.
	Name() string
	// Type returns whether this detects secrets or PII.
	Type() DetectionType
	// Detect scans text and returns all matches.
	Detect(text string) []Detection
}

// RegexDetector is a simple regex-based detector.
type RegexDetector struct {
	name      string
	dtype     DetectionType
	patterns  []*regexp.Regexp
}

// NewRegexDetector creates a detector from one or more regex patterns.
func NewRegexDetector(name string, dtype DetectionType, patterns ...string) *RegexDetector {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}
	return &RegexDetector{name: name, dtype: dtype, patterns: compiled}
}

func (d *RegexDetector) Name() string        { return d.name }
func (d *RegexDetector) Type() DetectionType  { return d.dtype }

func (d *RegexDetector) Detect(text string) []Detection {
	var results []Detection
	seen := make(map[[2]int]bool) // patterns of one detector can match the same span

	for _, re := range d.patterns {
		for _, m := range matchSpans(re, text) {
			if seen[m] {
				continue
			}
			seen[m] = true
			results = append(results, Detection{
				Type:  d.dtype,
				Name:  d.name,
				Value: text[m[0]:m[1]],
				Start: m[0],
				End:   m[1],
			})
		}
	}
	return results
}

// matchSpans returns the span of every match. If the pattern has a capture
// group, the span is the group: the rest of the match is only context.
func matchSpans(re *regexp.Regexp, text string) [][2]int {
	var spans [][2]int
	if re.NumSubexp() == 0 {
		for _, m := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, [2]int{m[0], m[1]})
		}
		return spans
	}
	// Resume right after the group, so a separator shared by two adjacent
	// values can serve as context for both.
	for pos := 0; pos < len(text); {
		m := re.FindStringSubmatchIndex(text[pos:])
		if m == nil || m[3] <= 0 {
			break
		}
		spans = append(spans, [2]int{pos + m[2], pos + m[3]})
		pos += m[3]
	}
	return spans
}

// Registry holds all registered detectors and runs them.
type Registry struct {
	detectors []Detector
}

// NewRegistry creates a Registry with the default set of detectors.
func NewRegistry() *Registry {
	return NewRegistryWithHashes(nil)
}

// NewRegistryWithHashes creates a Registry including a hash-based detector
// for the given hex SHA-256 hashes (exact secret values, never stored in plain).
func NewRegistryWithHashes(hexHashes []string) *Registry {
	return NewRegistryFull(hexHashes, nil)
}

// NewRegistryFull creates a Registry with optional hash-based and voice detectors.
func NewRegistryFull(hexHashes []string, bannedPhrases []string) *Registry {
	r := &Registry{}
	// Register secret detectors.
	for _, d := range DefaultSecretDetectors() {
		r.detectors = append(r.detectors, d)
	}
	// Register entropy-based secret detector.
	r.detectors = append(r.detectors, NewEntropyDetector())
	// Register hash-based custom secret detector.
	if len(hexHashes) > 0 {
		r.detectors = append(r.detectors, NewHashDetector(hexHashes))
	}
	// Register PII detectors.
	for _, d := range DefaultPIIDetectors() {
		r.detectors = append(r.detectors, d)
	}
	// Register prompt-injection detector.
	r.detectors = append(r.detectors, NewInjectionDetector())
	// Register AI-voice detector.
	if len(bannedPhrases) > 0 {
		r.detectors = append(r.detectors, NewVoiceDetector(bannedPhrases))
	}
	return r
}

// DetectAll runs all detectors against the given text.
func (r *Registry) DetectAll(text string) []Detection {
	var all []Detection
	for _, d := range r.detectors {
		all = append(all, d.Detect(text)...)
	}
	return all
}

// DetectSecrets runs only secret detectors.
func (r *Registry) DetectSecrets(text string) []Detection {
	var all []Detection
	for _, d := range r.detectors {
		if d.Type() == TypeSecret {
			all = append(all, d.Detect(text)...)
		}
	}
	return all
}

// DetectPII runs only PII detectors.
func (r *Registry) DetectPII(text string) []Detection {
	var all []Detection
	for _, d := range r.detectors {
		if d.Type() == TypePII {
			all = append(all, d.Detect(text)...)
		}
	}
	return all
}
