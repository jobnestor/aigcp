package detect

import (
	"os"
	"regexp"
	"strings"
)

// VoiceType marks AI-voice cliché detections (banned phrases from a
// human-voice policy list, e.g. deploy_jobster's voice/banned-phrases.txt).
const TypeVoice DetectionType = "voice"

// VoiceDetector flags banned AI-voice phrases in text.
type VoiceDetector struct {
	phrases []string
	regexes []*regexp.Regexp
}

// NewVoiceDetector creates a detector from a list of banned phrases.
// Phrases are matched case-insensitively as literal substrings.
func NewVoiceDetector(phrases []string) *VoiceDetector {
	d := &VoiceDetector{}
	for _, p := range phrases {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		d.phrases = append(d.phrases, p)
		d.regexes = append(d.regexes, regexp.MustCompile(`(?i)`+regexp.QuoteMeta(p)))
	}
	return d
}

// LoadPhrasesFromFile reads one banned phrase per line (blank lines and
// #-comments ignored).
func LoadPhrasesFromFile(path string) ([]string, error) {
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

// Name returns the detector identifier.
func (d *VoiceDetector) Name() string { return "ai_voice" }

// Type returns voice.
func (d *VoiceDetector) Type() DetectionType { return TypeVoice }

// Detect scans text for banned phrases.
func (d *VoiceDetector) Detect(text string) []Detection {
	var results []Detection
	seen := make(map[string]bool)
	for i, re := range d.regexes {
		for _, m := range re.FindAllStringIndex(text, -1) {
			key := d.phrases[i]
			if seen[key] {
				continue
			}
			seen[key] = true
			results = append(results, Detection{
				Type:  TypeVoice,
				Name:  "ai_voice:" + key,
				Value: text[m[0]:m[1]],
				Start: m[0],
				End:   m[1],
			})
		}
	}
	return results
}
