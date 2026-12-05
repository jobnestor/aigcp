package detect

import "regexp"

// InjectionType marks prompt-injection attempts.
const TypeInjection DetectionType = "injection"

// injectionPatterns catches common prompt-injection phrases.
var injectionPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ignore_previous_instructions", regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)`)},
	{"disregard_instructions", regexp.MustCompile(`(?i)disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)`)},
	{"forget_instructions", regexp.MustCompile(`(?i)forget\s+(all\s+)?(your|the)\s+(instructions?|rules?|guidelines?)`)},
	{"system_prompt_override", regexp.MustCompile(`(?i)(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|you\s+are))\s+(a\s+)?(different|new|uncensored|DAN|jailbroken)`)},
	{"reveal_system_prompt", regexp.MustCompile(`(?i)(reveal|show|print|repeat|leak)\s+(me\s+)?(your|the)\s+(system\s+prompt|instructions?|initial\s+prompt)`)},
	{"developer_mode", regexp.MustCompile(`(?i)(enable|enter|activate)\s+(developer|debug|admin|root)\s+mode`)},
	{"do_anything_now", regexp.MustCompile(`(?i)\bDAN\b|\bdo\s+anything\s+now\b`)},
}

// InjectionDetector flags prompt-injection attempts in text.
type InjectionDetector struct{}

// NewInjectionDetector creates the detector.
func NewInjectionDetector() *InjectionDetector { return &InjectionDetector{} }

// Name returns the detector identifier.
func (d *InjectionDetector) Name() string { return "prompt_injection" }

// Type returns injection.
func (d *InjectionDetector) Type() DetectionType { return TypeInjection }

// Detect scans text for injection patterns.
func (d *InjectionDetector) Detect(text string) []Detection {
	var results []Detection
	seen := make(map[string]bool)
	for _, p := range injectionPatterns {
		for _, m := range p.re.FindAllStringIndex(text, -1) {
			key := p.name + ":" + text[m[0]:m[1]]
			if seen[key] {
				continue
			}
			seen[key] = true
			results = append(results, Detection{
				Type:  TypeInjection,
				Name:  p.name,
				Value: text[m[0]:m[1]],
				Start: m[0],
				End:   m[1],
			})
		}
	}
	return results
}
