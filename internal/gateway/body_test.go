package gateway

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/jobnestor/aigcp/internal/detect"
)

// Built by concatenation so secret scanners don't flag this file.
const testAWSKey = "AKIA" + "QWERTYUIOPASDFGH"

func TestExtractContentSeesEveryTextField(t *testing.T) {
	cases := map[string]string{
		"string content":   `{"messages":[{"role":"user","content":"KEY"}]}`,
		"content parts":    `{"messages":[{"role":"system","content":"hi"},{"role":"user","content":[{"type":"text","text":"KEY"}]}]}`,
		"tool call args":   `{"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","function":{"name":"x","arguments":"{\"k\":\"KEY\"}"}}]}]}`,
		"tool definition":  `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"x","description":"KEY"}}]}`,
		"response tool call": `{"choices":[{"message":{"content":"ok","tool_calls":[{"function":{"name":"x","arguments":"{\"k\":\"KEY\"}"}}]}}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got := extractContent([]byte(strings.ReplaceAll(body, "KEY", testAWSKey)))
			if !strings.Contains(got, testAWSKey) {
				t.Fatalf("key not visible to detectors, got %q", got)
			}
		})
	}
}

func TestExtractContentSkipsOpaqueFields(t *testing.T) {
	got := extractContent([]byte(`{"id":"chatcmpl-OPAQUE","model":"gpt-4o","messages":[
		{"role":"tool","tool_call_id":"call_OPAQUE","content":"hi"},
		{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,OPAQUE"}}]}]}`))
	if got != "hi\n" {
		t.Fatalf("got %q, want only the message text", got)
	}
}

// assertRedacts runs body through detection + redaction and compares as JSON.
func assertRedacts(t *testing.T, body, want string) {
	t.Helper()
	out := redactBody([]byte(body), detect.NewRegistry().DetectAll(extractContent([]byte(body))))
	var g, w interface{}
	if err := json.Unmarshal(out, &g); err != nil {
		t.Fatalf("redacted body is not valid JSON: %v\n%s", err, out)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("got  %s\nwant %s", out, want)
	}
}

func TestRedactBodyKeepsMessagesSeparate(t *testing.T) {
	assertRedacts(t,
		`{"messages":[{"role":"system","content":"Be brief"},{"role":"user","content":"mail bob@example.com now"}]}`,
		`{"messages":[{"role":"system","content":"Be brief"},{"role":"user","content":"mail [REDACTED:email] now"}]}`)
}

func TestRedactBodyContentParts(t *testing.T) {
	assertRedacts(t,
		`{"messages":[{"role":"user","content":[{"type":"text","text":"mail bob@example.com"}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"text","text":"mail [REDACTED:email]"}]}]}`)
}

// A bare number in tool arguments looks like a phone number; replacing it in
// place would leave the arguments unparseable.
func TestRedactBodyKeepsToolArgumentsValidJSON(t *testing.T) {
	assertRedacts(t,
		`{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"x","arguments":"{\"to\":\"bob@example.com\",\"ts\":1733900000}"}}]}]}`,
		`{"messages":[{"role":"assistant","tool_calls":[{"function":{"name":"x","arguments":"{\"to\":\"[REDACTED:email]\",\"ts\":1733900000}"}}]}]}`)
}

func TestRedactBodyPreservesLargeNumbers(t *testing.T) {
	body := `{"messages":[{"role":"user","content":"mail bob@example.com"}],"seed":9007199254740993}`
	out := redactBody([]byte(body), detect.NewRegistry().DetectAll(extractContent([]byte(body))))
	if !strings.Contains(string(out), "9007199254740993") {
		t.Fatalf("seed was altered: %s", out)
	}
}
