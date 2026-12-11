package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jobnestor/aigcp/internal/approval"
	"github.com/jobnestor/aigcp/internal/audit"
	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/canary"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/detect"
	"github.com/jobnestor/aigcp/internal/policy"
)

type testEnv struct {
	gw       *Gateway
	store    *database.SQLiteStore
	canaries *canary.Service
	upstream *httptest.Server
	received []string         // bodies the upstream got
	reply    string           // body the upstream returns
	stream   http.HandlerFunc // replaces reply if set
}

// newTestEnv wires a gateway with a real store, a fake provider and no
// policies, so anything that gets blocked was not blocked by a policy rule.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{reply: `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`}
	store, err := database.NewSQLiteStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := database.RunMigrations(store.DB()); err != nil {
		t.Fatal(err)
	}
	env.store = store
	env.canaries = canary.NewService(store)
	env.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		env.received = append(env.received, string(b))
		if env.stream != nil {
			w.Header().Set("Content-Type", "text/event-stream")
			env.stream(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, env.reply)
	}))
	t.Cleanup(env.upstream.Close)
	env.gw = New(env.upstream.URL, "key", nil, nil, detect.NewRegistry(), policy.NewLoader("", store),
		approval.NewService(store), audit.NewRecorder(store), env.canaries, false)
	return env
}

func (e *testEnv) post(path, content string) *httptest.ResponseRecorder {
	body := `{"model":"gpt-4o","messages":[{"role":"user","content":"` + content + `"}]}`
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), &auth.Principal{Type: auth.PrincipalAgent, ID: "agent-1", Name: "coder"}))
	rec := httptest.NewRecorder()
	e.gw.ServeHTTP(rec, req)
	return rec
}

// requestEvent returns the audit entry for the request itself.
func (e *testEnv) requestEvent(t *testing.T) database.AuditEvent {
	t.Helper()
	events, _, err := e.store.SearchAuditEvents(context.Background(), database.AuditSearchParams{PrincipalID: "agent-1"})
	if err != nil || len(events) != 1 {
		t.Fatalf("got %d events, %v; want 1", len(events), err)
	}
	return events[0]
}

func (e *testEnv) plant(t *testing.T) *canary.Planted {
	t.Helper()
	p, err := e.canaries.Create(context.Background(), "agent-1", "coder", "repo/.env")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuditRecordsWhereTheRequestWent(t *testing.T) {
	env := newTestEnv(t)
	env.post("/v1/chat/completions", "hello")
	want := strings.TrimPrefix(env.upstream.URL, "http://")
	if got := env.requestEvent(t).Upstream; got != want {
		t.Fatalf("upstream = %q, want %q", got, want)
	}
}

func TestCanaryInRequestIsBlockedAndAttributed(t *testing.T) {
	env := newTestEnv(t)
	rec := env.post("/v1/chat/completions", "found "+env.plant(t).KeyID)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
	if len(env.received) != 0 {
		t.Errorf("request reached the provider: %v", env.received)
	}
	ev := env.requestEvent(t)
	if ev.Decision != "deny" || !strings.Contains(ev.DetectionsSummary, "canary:coder@repo/.env") {
		t.Errorf("audit = %q / %q, want deny naming the canary", ev.Decision, ev.DetectionsSummary)
	}
	if ev.Upstream != "" {
		t.Errorf("upstream = %q for a request that was never sent", ev.Upstream)
	}
}

// Whoever is driving the agent must not learn which credentials are decoys.
func TestCanaryIsNotRevealedToTheAgent(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/check"} {
		t.Run(path, func(t *testing.T) {
			env := newTestEnv(t)
			rec := env.post(path, "found "+env.plant(t).KeyID)
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", rec.Code)
			}
			if strings.Contains(strings.ToLower(rec.Body.String()), "canary") {
				t.Errorf("response reveals the canary: %s", rec.Body)
			}
		})
	}
}

// The agent never sent it, so a canary coming back means it leaked elsewhere.
func TestCanaryInResponseIsBlocked(t *testing.T) {
	env := newTestEnv(t)
	env.reply = `{"choices":[{"message":{"content":"try ` + env.plant(t).KeyID + `"}}]}`
	rec := env.post("/v1/chat/completions", "hello")
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "AKIA") {
		t.Fatalf("got %d %s, want 403 without the key", rec.Code, rec.Body)
	}
	_, n, err := env.store.SearchAuditEvents(context.Background(), database.AuditSearchParams{DetectionType: "canary:coder@repo/.env"})
	if err != nil || n != 1 {
		t.Fatalf("got %d audit events naming the canary, %v; want 1", n, err)
	}
}

func TestApprovedRequestIsRedacted(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.gw.policyLoader.ImportFromYAML([]byte(`
- id: redact-pii
  rules: [{id: r, conditions: [{field: detection.type, operator: eq, value: pii}], action: redact}]
- id: approve
  rules: [{id: a, action: require_approval}]
`)); err != nil {
		t.Fatal(err)
	}
	env.post("/v1/chat/completions", "mail bob@example.com")
	pending, err := env.gw.approvals.List(context.Background(), "pending")
	if err != nil || len(pending) != 1 {
		t.Fatalf("got %d pending approvals, %v; want 1", len(pending), err)
	}
	if _, err := env.gw.approvals.Decide(context.Background(), pending[0].ID, "admin", true); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/approvals/"+pending[0].ID, nil)
	req = req.WithContext(auth.ContextWithPrincipal(req.Context(), &auth.Principal{Type: auth.PrincipalAgent, ID: "agent-1", Name: "coder"}))
	env.gw.ServeHTTP(httptest.NewRecorder(), req)

	if len(env.received) != 1 || !strings.Contains(env.received[0], "mail [REDACTED:email]") {
		t.Fatalf("provider got %v, want one redacted request", env.received)
	}
}
