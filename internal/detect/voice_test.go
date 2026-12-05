package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadTestPhrases loads a few banned phrases from the shipped list file so the
// test source itself never contains a banned word.
func loadTestPhrases(t *testing.T, n int) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "policies", "banned-phrases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	phrases, err := LoadPhrasesFromFile(filepath.Join("..", "..", "policies", "banned-phrases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_ = data
	if len(phrases) < n {
		t.Fatalf("need %d phrases, have %d", n, len(phrases))
	}
	return phrases[:n]
}

func TestVoiceDetectorFlagsBannedPhrase(t *testing.T) {
	phrases := loadTestPhrases(t, 3)
	d := NewVoiceDetector(phrases)
	text := "Let's " + phrases[0] + " into a " + phrases[1] + ", " + phrases[2] + " solution."
	results := d.Detect(text)
	if len(results) != 3 {
		t.Fatalf("expected 3 detections, got %d: %v", len(results), results)
	}
	for _, r := range results {
		if r.Type != TypeVoice {
			t.Fatalf("wrong type: %v", r)
		}
	}
}

func TestVoiceDetectorCaseInsensitive(t *testing.T) {
	phrases := loadTestPhrases(t, 1)
	d := NewVoiceDetector([]string{phrases[0]})
	upper := strings.ToUpper(phrases[0])
	if results := d.Detect(upper + " into it"); len(results) != 1 {
		t.Fatalf("expected case-insensitive match, got %v", results)
	}
}

func TestVoiceDetectorClean(t *testing.T) {
	phrases := loadTestPhrases(t, 2)
	d := NewVoiceDetector(phrases)
	if results := d.Detect("Here is the result. It works."); len(results) != 0 {
		t.Fatalf("clean text flagged: %v", results)
	}
}

func TestVoiceDetectorSkipsCommentsAndBlanks(t *testing.T) {
	d := NewVoiceDetector([]string{"# comment", "", "alpha-beta"})
	if len(d.phrases) != 1 || d.phrases[0] != "alpha-beta" {
		t.Fatalf("expected only 'alpha-beta', got %v", d.phrases)
	}
}

func TestRegistryFullIncludesVoice(t *testing.T) {
	phrases := loadTestPhrases(t, 1)
	r := NewRegistryFull(nil, phrases)
	d := r.DetectAll("a rich " + phrases[0] + " of features")
	found := false
	for _, det := range d {
		if det.Type == TypeVoice {
			found = true
		}
	}
	if !found {
		t.Fatal("expected voice detection via registry")
	}
}
