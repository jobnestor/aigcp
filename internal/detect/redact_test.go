package detect

import (
	"strings"
	"testing"
)

// Built by concatenation so secret scanners don't flag this file.
const testAWSKey = "AKIA" + "QWERTYUIOPASDFGH"

func redactAll(text string) string {
	return Redact(text, NewRegistry().DetectAll(text))
}

func TestRedactEveryOccurrenceOfRepeatedValue(t *testing.T) {
	out := redactAll("mail bob@example.com or again bob@example.com")
	if strings.Contains(out, "bob@example.com") {
		t.Fatalf("a repeated value was left in: %q", out)
	}
}

func TestRedactAdjacentKeys(t *testing.T) {
	out := redactAll(testAWSKey + " " + testAWSKey)
	if strings.Contains(out, testAWSKey) {
		t.Fatalf("second of two adjacent keys was left in: %q", out)
	}
}

func TestRedactKeepsSurroundingPunctuation(t *testing.T) {
	out := redactAll(`{"key":"` + testAWSKey + `"}`)
	if want := `{"key":"[REDACTED:aws_access_key]"}`; out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestRedactOverlappingDetectionsCoversBoth(t *testing.T) {
	out := Redact("xx SECRETVALUE yy", []Detection{
		{Name: "outer", Start: 3, End: 14},
		{Name: "inner", Start: 9, End: 12},
	})
	if want := "xx [REDACTED:outer] yy"; out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}

func TestVoiceFindsEveryCaseVariant(t *testing.T) {
	text := "Delve in, then delve again"
	out := Redact(text, NewVoiceDetector([]string{"delve"}).Detect(text))
	if strings.Contains(strings.ToLower(strings.ReplaceAll(out, "[REDACTED:ai_voice:delve]", "")), "delve") {
		t.Fatalf("phrase left in: %q", out)
	}
}
