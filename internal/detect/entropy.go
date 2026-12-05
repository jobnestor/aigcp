package detect

import (
	"math"
	"regexp"
	"strings"
)

// High-entropy token detection: catches unknown secret formats by measuring
// Shannon entropy. A random 32+ char alphanumeric string has entropy ~5+ bits/char.

var tokenCandidateRe = regexp.MustCompile(`[A-Za-z0-9_\-/+]{20,}`)

const (
	minEntropyTokenLen = 20
	entropyThreshold   = 4.5 // bits per char
)

// EntropyDetector flags high-entropy strings that look like random secrets.
type EntropyDetector struct{}

// NewEntropyDetector creates the detector.
func NewEntropyDetector() *EntropyDetector { return &EntropyDetector{} }

// Name returns the detector identifier.
func (d *EntropyDetector) Name() string { return "high_entropy" }

// Type returns secret.
func (d *EntropyDetector) Type() DetectionType { return TypeSecret }

// Detect scans text for high-entropy tokens.
func (d *EntropyDetector) Detect(text string) []Detection {
	var results []Detection
	seen := make(map[string]bool)
	for _, m := range tokenCandidateRe.FindAllStringIndex(text, -1) {
		tok := text[m[0]:m[1]]
		if len(tok) < minEntropyTokenLen || seen[tok] {
			continue
		}
		seen[tok] = true
		// Skip pure lowercase words (likely prose, not secrets).
		if !strings.ContainsAny(tok, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-") {
			continue
		}
		if shannonEntropy(tok) >= entropyThreshold {
			results = append(results, Detection{
				Type:  TypeSecret,
				Name:  "high_entropy",
				Value: tok,
				Start: m[0],
				End:   m[1],
			})
		}
	}
	return results
}

// shannonEntropy returns bits of entropy per character.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}
	var entropy float64
	n := float64(len(s))
	for _, count := range freq {
		p := float64(count) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
