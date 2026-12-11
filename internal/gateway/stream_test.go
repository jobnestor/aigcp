package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/detect"
)

var filler = strings.Repeat("the quick brown fox ", 60) // well past the hold-back window

const redactPII = `[{id: p, rules: [{id: r, conditions: [{field: detection.type, operator: eq, value: pii}], action: redact}]}]`

// sse renders text as chat chunks of size bytes; format gets the JSON-quoted piece.
func sse(text string, size int, format string) string {
	var sb strings.Builder
	for len(text) > 0 {
		n := min(size, len(text))
		q, _ := json.Marshal(text[:n])
		fmt.Fprintf(&sb, "data: "+format+"\n\n", q)
		text = text[n:]
	}
	return sb.String()
}

const contentChunk = `{"id":"c","choices":[{"index":0,"delta":{"content":%s}}]}`
const argsChunk = `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":%s}}]}}]}`

func (e *testEnv) streams(body string) {
	e.stream = func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }
}

// joined reassembles one choice's text the way a client would.
func joined(t *testing.T, body string, choice int) string {
	t.Helper()
	var sb strings.Builder
	for _, line := range strings.Split(body, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var ev struct {
			Choices []struct {
				Index int
				Delta struct {
					Content   string
					ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
				}
			}
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			t.Fatalf("bad event %q: %v", data, err)
		}
		for _, c := range ev.Choices {
			if c.Index != choice {
				continue
			}
			sb.WriteString(c.Delta.Content)
			for _, tc := range c.Delta.ToolCalls {
				sb.WriteString(tc.Function.Arguments)
			}
		}
	}
	return sb.String()
}

func TestStreamCleanPassesThroughUnchanged(t *testing.T) {
	env := newTestEnv(t)
	body := ": ping\n\n" + sse(filler, 7, contentChunk) + "data: [DONE]\n\n"
	env.streams(body)
	if got := env.post("/v1/chat/completions", "hi").Body.String(); got != body {
		t.Fatalf("stream was altered: got %d bytes, want %d", len(got), len(body))
	}
}

func TestStreamRedactsAtAnyChunkSize(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.gw.policyLoader.ImportFromYAML([]byte(redactPII)); err != nil {
		t.Fatal(err)
	}
	text := "bob@example.com " + filler + "ask bob@example.com or amy@example.com " + filler + "end bob@example.com"
	want := detect.Redact(text, detect.NewRegistry().DetectAll(text))
	for size := 1; size <= 40; size++ {
		env.streams(sse(text, size, contentChunk) + "data: [DONE]\n\n")
		got := env.post("/v1/chat/completions", "hi").Body.String()
		if joined(t, got, 0) != want || !strings.HasSuffix(got, "data: [DONE]\n\n") {
			t.Fatalf("chunk size %d: got %q", size, joined(t, got, 0))
		}
	}
}

func TestStreamCanaryBeforeAnythingIsSentGets403(t *testing.T) {
	env := newTestEnv(t)
	env.streams(sse("try "+env.plant(t).KeyID, 3, contentChunk))
	if rec := env.post("/v1/chat/completions", "hi"); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d %s, want 403", rec.Code, rec.Body)
	}
}

func TestStreamCanaryMidwayEndsTheStream(t *testing.T) {
	env := newTestEnv(t)
	env.streams(sse(filler+env.plant(t).KeyID+filler, 3, contentChunk) + "data: [DONE]\n\n")
	body := env.post("/v1/chat/completions", "hi").Body.String()
	if !strings.Contains(body, `"error"`) || strings.Contains(body, "[DONE]") {
		t.Errorf("want an error event and no [DONE], got ...%s", body[max(0, len(body)-200):])
	}
	if strings.Contains(joined(t, body, 0), "AKIA") {
		t.Error("part of the key was sent")
	}
}

func TestStreamInterleavedChoices(t *testing.T) {
	env := newTestEnv(t)
	text := filler + env.plant(t).KeyID
	var body strings.Builder
	for i := 0; i < len(text); i += 4 {
		q, _ := json.Marshal(text[i:min(i+4, len(text))])
		fmt.Fprintf(&body, `data: {"choices":[{"index":0,"delta":{"content":"fox "}}]}`+"\n\n")
		fmt.Fprintf(&body, `data: {"choices":[{"index":1,"delta":{"content":%s}}]}`+"\n\n", q)
	}
	env.streams(body.String())
	if rec := env.post("/v1/chat/completions", "hi"); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rec.Code)
	}
}

func TestStreamToolArgumentsStayValidJSON(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.gw.policyLoader.ImportFromYAML([]byte(redactPII)); err != nil {
		t.Fatal(err)
	}
	args := `{"ts": 1733900000, "body":"hi\n555-123-4567\nbob@example.com"}`
	for size := 1; size <= len(args); size++ {
		env.streams(sse(args, size, argsChunk))
		got := joined(t, env.post("/v1/chat/completions", "hi").Body.String(), 0)
		if want := `{"ts": 1733900000, "body":"hi\n[REDACTED:phone]\n[REDACTED:email]"}`; got != want {
			t.Fatalf("chunk size %d: got %s", size, got)
		}
	}
}

func TestStreamKeyAfterEscapedNewlineInToolArguments(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.gw.policyLoader.ImportFromYAML([]byte(strings.ReplaceAll(strings.ReplaceAll(redactPII, "pii", "secret"), "redact", "deny"))); err != nil {
		t.Fatal(err)
	}
	env.streams(sse(`{"f":"a\n`+testAWSKey+`"}`, 5, argsChunk))
	if rec := env.post("/v1/chat/completions", "hi"); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d %s, want 403", rec.Code, rec.Body)
	}
}

func TestStreamIsStillIncremental(t *testing.T) {
	env := newTestEnv(t)
	release := make(chan struct{})
	env.stream = func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, sse(filler, 10, contentChunk))
		w.(http.Flusher).Flush()
		<-release
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.gw.ServeHTTP(w, r.WithContext(auth.ContextWithPrincipal(r.Context(), &auth.Principal{ID: "agent-1"})))
	}))
	defer srv.Close()
	defer close(release)

	got := make(chan error, 1)
	go func() {
		resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m"}`))
		if err == nil {
			defer resp.Body.Close()
			_, err = bufio.NewReader(resp.Body).ReadString('\n')
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived while the provider was still streaming")
	}
}

func TestStreamRoleEventDoesNotRuleOutA403(t *testing.T) {
	env := newTestEnv(t)
	env.streams(`data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}` + "\n\n" +
		sse("try "+env.plant(t).KeyID, 3, contentChunk))
	if rec := env.post("/v1/chat/completions", "hi"); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rec.Code)
	}
}
