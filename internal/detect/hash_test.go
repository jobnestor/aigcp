package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHashDetectorMatchesExactSecret(t *testing.T) {
	secret := "my-company-internal-codename-42"
	d := NewHashDetector([]string{HashString(secret)})

	results := d.Detect("please use my-company-internal-codename-42 to deploy")
	if len(results) != 1 {
		t.Fatalf("expected 1 detection, got %d", len(results))
	}
	if results[0].Name != "custom_secret" || results[0].Type != TypeSecret {
		t.Fatalf("wrong detection: %+v", results[0])
	}
}

func TestHashDetectorNoMatchOnClean(t *testing.T) {
	d := NewHashDetector([]string{HashString("secret-value-xyz")})
	if results := d.Detect("nothing sensitive here at all"); len(results) != 0 {
		t.Fatalf("expected no detections, got %v", results)
	}
}

func TestHashDetectorShortTokenIgnored(t *testing.T) {
	d := NewHashDetector([]string{HashString("short")})
	if results := d.Detect("short"); len(results) != 0 {
		t.Fatalf("tokens under %d chars should be ignored", minHashTokenLen)
	}
}

func TestHashDetectorPhraseEmbeddedInSentence(t *testing.T) {
	// Multi-word secret (<= 6 words) embedded in a sentence: caught by n-grams.
	secret := "acme internal launch codename"
	d := NewHashDetector([]string{HashString(secret)})
	results := d.Detect("note: the acme internal launch codename is sensitive\nnext line")
	if len(results) == 0 {
		t.Fatal("expected n-gram match for embedded phrase")
	}
}

func TestHashDetectorWholeLine(t *testing.T) {
	secret := "exact-line-secret-value-123"
	d := NewHashDetector([]string{HashString(secret)})
	results := d.Detect("some prose\nexact-line-secret-value-123\nmore prose")
	if len(results) == 0 {
		t.Fatal("expected whole-line match")
	}
}

func TestLoadHashesFromFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "hashes.txt")
	os.WriteFile(f, []byte("# comment\n\n"+HashString("abc123456")+"\n"+HashString("def456789")+"\n"), 0600)
	hashes, err := LoadHashesFromFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 2 {
		t.Fatalf("expected 2 hashes, got %d", len(hashes))
	}
}

func TestRegistryWithHashes(t *testing.T) {
	secret := "acme-prod-api-key-9f8e7d6c"
	r := NewRegistryWithHashes([]string{HashString(secret)})
	d := r.DetectAll("key is acme-prod-api-key-9f8e7d6c ok")
	found := false
	for _, det := range d {
		if det.Name == "custom_secret" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected custom_secret via registry")
	}
}
