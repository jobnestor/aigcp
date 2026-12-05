package detect

import (
	"strings"
	"testing"
)

func TestDetectAWSKey(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("my key is AKIAIOSFODNN7EXAMPLE ok")
	found := false
	for _, det := range d {
		if det.Name == "aws_access_key" && det.Type == TypeSecret {
			found = true
		}
	}
	if !found {
		t.Fatal("expected to detect AWS access key")
	}
}

func TestDetectOpenAIKey(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("use sk-abcdefghijklmnopqrstuvwxyz1234567890")
	found := false
	for _, det := range d {
		if det.Name == "openai_key" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected to detect OpenAI key")
	}
}

func TestDetectEmail(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("contact john.doe@example.com please")
	found := false
	for _, det := range d {
		if det.Name == "email" && det.Type == TypePII {
			found = true
			if det.Value != "john.doe@example.com" {
				t.Fatalf("wrong value: %q", det.Value)
			}
		}
	}
	if !found {
		t.Fatal("expected to detect email")
	}
}

func TestDetectGitHubPAT(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij")
	found := false
	for _, det := range d {
		if det.Name == "github_pat" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected to detect GitHub PAT")
	}
}

func TestNoFalsePositiveOnCleanText(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("hello world, this is a normal message about programming")
	if len(d) != 0 {
		t.Fatalf("expected no detections, got %d: %v", len(d), d)
	}
}

func TestRedactReplacesSecret(t *testing.T) {
	text := "key AKIAIOSFODNN7EXAMPLE here"
	r := NewRegistry()
	d := r.DetectAll(text)
	out := Redact(text, d)
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret not redacted: %q", out)
	}
	if !strings.Contains(out, "[REDACTED:aws_access_key]") {
		t.Fatalf("expected redaction placeholder, got %q", out)
	}
}

func TestRedactMultipleDetections(t *testing.T) {
	text := "email john@example.com and key sk-abcdefghijklmnopqrstuvwxyz1234567890 end"
	r := NewRegistry()
	d := r.DetectAll(text)
	out := Redact(text, d)
	if strings.Contains(out, "john@example.com") || strings.Contains(out, "sk-abcdefghijklmnopqrstuvwxyz1234567890") {
		t.Fatalf("not all redacted: %q", out)
	}
}

func TestRedactEmptyDetections(t *testing.T) {
	if out := Redact("hello", nil); out != "hello" {
		t.Fatalf("expected unchanged, got %q", out)
	}
}

func TestSummarizeDetections(t *testing.T) {
	d := []Detection{
		{Type: TypeSecret, Name: "aws_access_key"},
		{Type: TypeSecret, Name: "aws_access_key"},
		{Type: TypePII, Name: "email"},
	}
	s := SummarizeDetections(d)
	if !strings.Contains(s, "secret:aws_access_key(2)") || !strings.Contains(s, "pii:email(1)") {
		t.Fatalf("unexpected summary: %q", s)
	}
}

func TestDetectPhone(t *testing.T) {
	r := NewRegistry()
	d := r.DetectAll("call me at +47 123 45 678")
	found := false
	for _, det := range d {
		if det.Name == "phone" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected phone detection")
	}
}
