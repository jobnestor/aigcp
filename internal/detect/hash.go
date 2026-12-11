package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
)

// HashDetector matches exact sensitive values without storing them: it keeps
// only SHA-256 hashes and compares them against hashes of text segments.
// The secret itself never appears in the policy or config file.

var tokenSplitRe = regexp.MustCompile(`[^A-Za-z0-9_\-/+:=]+`)

const minHashTokenLen = 8

// HashDetector flags text segments whose SHA-256 is in the hash set.
type HashDetector struct {
	hashes map[string]bool
}

// NewHashDetector creates a detector from a set of hex-encoded SHA-256 hashes.
func NewHashDetector(hexHashes []string) *HashDetector {
	h := &HashDetector{hashes: make(map[string]bool, len(hexHashes))}
	for _, x := range hexHashes {
		x = strings.TrimSpace(strings.ToLower(x))
		if x != "" {
			h.hashes[x] = true
		}
	}
	return h
}

// LoadHashesFromFile reads one hex SHA-256 per line (blank lines and #-comments ignored).
func LoadHashesFromFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

// HashString returns the lowercase hex SHA-256 of s.
func HashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Name returns the detector identifier.
func (d *HashDetector) Name() string { return "custom_secret" }

// Type returns secret.
func (d *HashDetector) Type() DetectionType { return TypeSecret }

// maxNgramWords bounds phrase matching: secrets up to 6 words long are caught
// even when embedded in a sentence.
const maxNgramWords = 6

// Detect scans text for any segment whose hash is in the set.
// It hashes word n-grams (1..6 words), whole lines, and single tokens.
func (d *HashDetector) Detect(text string) []Detection {
	if len(d.hashes) == 0 {
		return nil
	}
	var results []Detection
	seen := make(map[[2]int]bool)

	check := func(seg string, start, end int) {
		span := [2]int{start, end}
		if len(seg) < minHashTokenLen || seen[span] {
			return
		}
		seen[span] = true
		if d.hashes[HashString(seg)] {
			results = append(results, Detection{
				Type:  TypeSecret,
				Name:  "custom_secret",
				Value: seg,
				Start: start,
				End:   end,
			})
		}
	}

	// Whole lines.
	lineStart := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			check(strings.TrimSpace(text[lineStart:i]), lineStart, i)
			lineStart = i + 1
		}
	}

	// Word n-grams with byte offsets.
	type word struct {
		text       string
		start, end int
	}
	var words []word
	pos := 0
	for _, tok := range tokenSplitRe.Split(text, -1) {
		if tok == "" {
			continue
		}
		idx := strings.Index(text[pos:], tok)
		if idx < 0 {
			continue
		}
		start := pos + idx
		words = append(words, word{tok, start, start + len(tok)})
		pos = start + len(tok)
	}
	for n := 1; n <= maxNgramWords && n <= len(words); n++ {
		for i := 0; i+n <= len(words); i++ {
			seg := words[i].text
			for j := 1; j < n; j++ {
				seg += " " + words[i+j].text
			}
			check(seg, words[i].start, words[i+n-1].end)
		}
	}

	return results
}
