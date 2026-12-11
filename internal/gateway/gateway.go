// Package gateway implements the upstream proxy that enforces policies on
// AI agent requests before forwarding them to the LLM provider.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jobnestor/aigcp/internal/approval"
	"github.com/jobnestor/aigcp/internal/audit"
	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/canary"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/detect"
	"github.com/jobnestor/aigcp/internal/metrics"
	"github.com/jobnestor/aigcp/internal/policy"
)

// Gateway is the reverse-proxy handler for AI API traffic.
type Gateway struct {
	defaultUpstream string
	routeFunc       func(model string) string // returns upstream base URL for a model
	keyFunc         func(model string) string // returns API key for a model
	httpClient      *http.Client
	detector        *detect.Registry
	policyLoader    *policy.Loader
	approvals       *approval.Service
	audit           *audit.Recorder
	canaries        *canary.Service
	logFull         bool
}

// New creates a new Gateway. routeFunc maps a model name to an upstream base
// URL; keyFunc maps a model name to the API key for that upstream.
// Nil funcs fall back to the single upstream/key.
func New(defaultUpstream, defaultAPIKey string, routeFunc, keyFunc func(string) string, det *detect.Registry, pl *policy.Loader, ap *approval.Service, au *audit.Recorder, ca *canary.Service, logFull bool) *Gateway {
	if routeFunc == nil {
		routeFunc = func(string) string { return defaultUpstream }
	}
	if keyFunc == nil {
		keyFunc = func(string) string { return defaultAPIKey }
	}
	return &Gateway{
		defaultUpstream: strings.TrimRight(defaultUpstream, "/"),
		routeFunc:       routeFunc,
		keyFunc:         keyFunc,
		httpClient:      &http.Client{Timeout: 120 * time.Second},
		detector:        det,
		policyLoader:    pl,
		approvals:       ap,
		audit:           au,
		canaries:        ca,
		logFull:         logFull,
	}
}

// ServeHTTP handles an incoming AI API request, enforcing policies before
// proxying to the upstream provider.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Approval poll/replay: GET /v1/approvals/{id}
	if strings.HasPrefix(r.URL.Path, "/v1/approvals/") && r.Method == http.MethodGet {
		g.handleApprovalPoll(w, r)
		return
	}
	// Pre-flight policy check: POST /v1/check (AGP) - evaluate without forwarding.
	if r.URL.Path == "/v1/check" && r.Method == http.MethodPost {
		g.handleCheck(w, r)
		return
	}

	principal := auth.PrincipalFromContext(r.Context())
	if principal == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	// Read the request body.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"reading request body"}`, http.StatusBadRequest)
		return
	}
	r.Body.Close()

	// Extract text content from the request for detection.
	content := extractContent(body)
	model := extractModel(body)

	// Run detection on the request content.
	detections := g.detector.DetectAll(content)
	detectionsSummary := detect.SummarizeDetections(detections)
	for _, d := range detections {
		metrics.RecordDetection(string(d.Type), d.Name)
	}

	// Build evaluation context and run policies.
	evalCtx := policy.EvalContext{
		PrincipalType: string(principal.Type),
		PrincipalID:   principal.ID,
		PrincipalName: principal.Name,
		Model:         model,
		Provider:      g.routeFunc(model),
		Endpoint:      r.URL.Path,
		Detections:    detections,
		Content:       content,
	}
	result := g.policyLoader.Evaluate(evalCtx)
	canaries := g.findCanaries(r.Context(), content, principal, "request")
	if len(canaries) > 0 {
		denyForCanary(result)
	}

	upstream := ""
	if result.Decision == policy.ActionAllow || result.Decision == policy.ActionRedact {
		upstream = hostOf(g.routeFunc(model))
	}

	// Log the audit event for the request decision.
	event, _ := g.audit.Record(r.Context(), audit.RecordInput{
		PrincipalType:     string(principal.Type),
		PrincipalID:       principal.ID,
		Endpoint:          r.URL.Path,
		Method:            r.Method,
		Model:             model,
		Decision:          string(result.Decision),
		DetectionsSummary: auditSummary(detections, canaries),
		PolicyTrace:       result.AppliedRules,
		Content:           content,
		LogFull:           g.logFull,
		Upstream:          upstream,
	})
	traceID := ""
	if event != nil {
		traceID = event.TraceID
	}

	metrics.RecordRequest(string(result.Decision), r.URL.Path)

	// Redact before storing for approval too: the stored body is what gets replayed.
	forwardBody := body
	if result.ShouldRedact && len(detections) > 0 {
		forwardBody = redactBody(body, detections)
		slog.Info("content redacted", "principal", principal.Name, "detections", detectionsSummary)
	}

	switch result.Decision {
	case policy.ActionDeny:
		slog.Info("request denied by policy", "principal", principal.Name, "trace", traceID)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Aigcp-Decision", "deny")
		w.Header().Set("X-Aigcp-Trace", traceID)
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error":  "request denied by policy",
			"trace":  traceID,
			"rules":  result.AppliedRules,
		})
		return

	case policy.ActionRequireApproval:
		slog.Info("request requires approval", "principal", principal.Name, "trace", traceID)
		apReq, err := g.approvals.Create(r.Context(),
			string(principal.Type), principal.ID,
			"chat_completion", fmt.Sprintf("%s %s → model=%s", r.Method, r.URL.Path, model),
			firstRuleID(result.AppliedRules), string(forwardBody),
		)
		approvalID := ""
		if err == nil {
			approvalID = apReq.ID
			metrics.RecordApproval("pending")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Aigcp-Decision", "require_approval")
		w.Header().Set("X-Aigcp-Trace", traceID)
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error":        "request requires approval",
			"approval_id":  approvalID,
			"trace":        traceID,
		})
		return
	}

	// Forward to upstream.
	g.proxyRequest(w, r, forwardBody, principal, model, traceID, detectionsSummary, result.AppliedRules)
}

// handleCheck implements AGP POST /v1/check - pre-flight policy evaluation
// without forwarding to the upstream.
func (g *Gateway) handleCheck(w http.ResponseWriter, r *http.Request) {
	principal := auth.PrincipalFromContext(r.Context())
	if principal == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"reading request body"}`, http.StatusBadRequest)
		return
	}
	r.Body.Close()

	content := extractContent(body)
	model := extractModel(body)
	detections := g.detector.DetectAll(content)
	for _, d := range detections {
		metrics.RecordDetection(string(d.Type), d.Name)
	}

	result := g.policyLoader.Evaluate(policy.EvalContext{
		PrincipalType: string(principal.Type),
		PrincipalID:   principal.ID,
		PrincipalName: principal.Name,
		Model:         model,
		Provider:      g.routeFunc(model),
		Endpoint:      "/v1/check",
		Detections:    detections,
		Content:       content,
	})
	canaries := g.findCanaries(r.Context(), content, principal, "check")
	if len(canaries) > 0 {
		denyForCanary(result)
	}
	metrics.RecordRequest(string(result.Decision)+"_check", "/v1/check")

	// Audit the check too.
	event, _ := g.audit.Record(r.Context(), audit.RecordInput{
		PrincipalType:     string(principal.Type),
		PrincipalID:       principal.ID,
		Endpoint:          "/v1/check",
		Method:            r.Method,
		Model:             model,
		Decision:          string(result.Decision) + " (check)",
		DetectionsSummary: auditSummary(detections, canaries),
		PolicyTrace:       result.AppliedRules,
		Content:           content,
		LogFull:           g.logFull,
	})
	trace := ""
	if event != nil {
		trace = event.TraceID
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Aigcp-Decision", string(result.Decision))
	w.Header().Set("X-Aigcp-Trace", trace)

	status := http.StatusOK
	if result.Decision == policy.ActionDeny {
		status = http.StatusForbidden
	} else if result.Decision == policy.ActionRequireApproval {
		status = http.StatusAccepted
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"decision":   string(result.Decision),
		"trace":      trace,
		"detections": detect.SummarizeDetections(detections),
		"rules":      result.AppliedRules,
	})
}

// handleApprovalPoll lets an agent poll an approval and, once approved,
// replays the original request upstream and returns the real response.
func (g *Gateway) handleApprovalPoll(w http.ResponseWriter, r *http.Request) {
	principal := auth.PrincipalFromContext(r.Context())
	if principal == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/approvals/")
	apReq, err := g.approvals.Get(r.Context(), id)
	if err != nil {
		http.Error(w, `{"error":"approval not found"}`, http.StatusNotFound)
		return
	}
	// Only the requesting principal can poll.
	if apReq.PrincipalID != principal.ID {
		http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch apReq.Status {
	case "pending":
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]string{"status": "pending", "approval_id": id})
	case "denied":
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"status": "denied", "approval_id": id})
	case "approved":
		// Replay the original request upstream.
		w.Header().Set("X-Aigcp-Decision", "allow")
		g.replayApproved(w, r, apReq, principal)
	}
}

// replayApproved re-sends a previously approved request to the upstream LLM.
func (g *Gateway) replayApproved(w http.ResponseWriter, r *http.Request, apReq *database.ApprovalRequest, principal *auth.Principal) {
	body := []byte(apReq.RequestBody)
	if len(body) == 0 {
		http.Error(w, `{"error":"no stored request body"}`, http.StatusBadRequest)
		return
	}
	// Build a synthetic request to the original endpoint.
	model := extractModel(body)
	fakeReq := r.Clone(r.Context())
	fakeReq.Method = http.MethodPost
	fakeReq.URL.Path = "/v1/chat/completions"
	fakeReq.Body = io.NopCloser(bytes.NewReader(body))

	// Log audit for the replay.
	event, _ := g.audit.Record(r.Context(), audit.RecordInput{
		PrincipalType: string(principal.Type),
		PrincipalID:   principal.ID,
		Endpoint:      "/v1/chat/completions (approved replay)",
		Method:        "POST",
		Model:         model,
		Decision:      "allow (approved)",
		Content:       extractContent(body),
		LogFull:       g.logFull,
		Upstream:      hostOf(g.routeFunc(model)),
	})
	traceID := ""
	if event != nil {
		traceID = event.TraceID
	}
	g.proxyRequest(w, fakeReq, body, principal, model, traceID, "", nil)
}

// proxyRequest forwards the (possibly redacted) request to the upstream LLM
// provider and streams the response back.
func (g *Gateway) proxyRequest(w http.ResponseWriter, r *http.Request, body []byte, principal *auth.Principal, model, traceID, detectionsSummary string, appliedRules []policy.AppliedRule) {
	upstreamURL := g.routeFunc(model) + r.URL.Path
	if r.URL.RawQuery != "" {
		upstreamURL += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, `{"error":"creating upstream request"}`, http.StatusInternalServerError)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.keyFunc(model))
	// Forward select headers.
	for _, h := range []string{"Accept", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		slog.Error("upstream request failed", "error", err)
		metrics.RecordUpstreamError()
		http.Error(w, `{"error":"upstream request failed"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// SSE / streaming: pipe through chunk-by-chunk, accumulating for audit.
	// Headers must be sent before streaming starts.
	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "text/event-stream") {
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("X-Aigcp-Decision", "allow")
		w.Header().Set("X-Aigcp-Trace", traceID)
		w.WriteHeader(resp.StatusCode)
		g.streamResponse(w, r, resp.Body, traceID, principal)
		return
	}

	// Non-streaming: read the full body FIRST so response policy can replace it
	// before any headers are sent.
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		slog.Error("reading upstream response", "error", err)
		http.Error(w, `{"error":"reading upstream response"}`, http.StatusBadGateway)
		return
	}

	respContent := extractContent(respBody)
	respDetections := g.detector.DetectAll(respContent)
	for _, d := range respDetections {
		metrics.RecordDetection(string(d.Type), d.Name)
	}

	// Evaluate policies on the response too (endpoint marker: /response).
	respResult := g.policyLoader.Evaluate(policy.EvalContext{
		PrincipalType: string(principal.Type),
		PrincipalID:   principal.ID,
		PrincipalName: principal.Name,
		Model:         model,
		Provider:      g.routeFunc(model),
		Endpoint:      "/response",
		Detections:    respDetections,
		Content:       respContent,
	})
	respCanaries := g.findCanaries(r.Context(), respContent, principal, "response")
	if len(respCanaries) > 0 {
		denyForCanary(respResult)
	}
	metrics.RecordRequest(string(respResult.Decision)+"_response", "/response")

	if traceID != "" {
		g.audit.RecordResponse(r.Context(), traceID, respContent, auditSummary(respDetections, respCanaries), g.logFull)
	}

	// Now headers can be set knowing the final body.
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Aigcp-Decision", "allow")
	w.Header().Set("X-Aigcp-Trace", traceID)

	switch respResult.Decision {
	case policy.ActionDeny:
		slog.Warn("upstream response denied by policy", "principal", principal.Name,
			"summary", detect.SummarizeDetections(respDetections))
		w.Header().Del("Content-Length") // body is replaced; let Go re-frame
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"error": "upstream response blocked by policy",
			"trace": traceID,
			"detections": detect.SummarizeDetections(respDetections),
		})
		return
	default:
		if len(respDetections) > 0 {
			slog.Warn("detections in upstream response", "principal", principal.Name,
				"summary", detect.SummarizeDetections(respDetections))
			if respResult.ShouldRedact {
				respBody = redactBody(respBody, respDetections)
			}
		}
	}

	// Content-Length may be stale after redaction; drop it so Go re-frames.
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)

	w.Write(respBody)
}

// streamResponse pipes an SSE (or any streaming) response through to the
// client while accumulating the content for post-hoc audit logging.
func (g *Gateway) streamResponse(w http.ResponseWriter, r *http.Request, body io.Reader, traceID string, principal *auth.Principal) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	var accumulated strings.Builder

	for {
		n, err := body.Read(buf)
		if n > 0 {
			accumulated.Write(buf[:n])
			w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			slog.Error("stream read error", "error", err)
			break
		}
	}

	// Post-stream: scan accumulated content for audit.
	content := extractContent([]byte(accumulated.String()))
	detections := g.detector.DetectAll(content)
	if len(detections) > 0 {
		slog.Warn("detections in streamed response", "principal", principal.Name,
			"summary", detect.SummarizeDetections(detections))
	}
	// Already sent to the client, so a canary here can only raise the alarm.
	canaries := g.findCanaries(r.Context(), content, principal, "response")
	if traceID != "" {
		g.audit.RecordResponse(r.Context(), traceID, content, auditSummary(detections, canaries), g.logFull)
	}
}

// findCanaries looks for planted credentials in text and raises the alarm for
// each one. Results go to operators only (log, metrics, audit), never to the
// agent, which must not learn that a credential is a decoy.
func (g *Gateway) findCanaries(ctx context.Context, text string, principal *auth.Principal, seenIn string) []detect.Detection {
	hits, err := g.canaries.Match(ctx, text)
	if err != nil {
		slog.Error("canary check failed", "error", err)
		return nil
	}
	var found []detect.Detection
	for _, c := range hits {
		slog.Error("CANARY TRIPPED", "planted_for", c.AgentName, "planted_at", c.Label,
			"seen_in", seenIn, "principal", principal.Name, "principal_id", principal.ID)
		metrics.RecordCanaryHit(c.AgentName, seenIn)
		found = append(found, detect.Detection{Type: detect.TypeCanary, Name: c.AgentName + "@" + c.Label})
	}
	return found
}

// denyForCanary blocks regardless of policy. If policy already denied, the
// result is left alone so it looks like any other blocked secret.
func denyForCanary(result *policy.EvaluationResult) {
	if result.Decision == policy.ActionDeny {
		return
	}
	result.Decision = policy.ActionDeny
	result.AppliedRules = append(result.AppliedRules, policy.AppliedRule{
		RuleID: "blocked-credential", PolicyID: "builtin", Decision: policy.ActionDeny,
	})
}

func auditSummary(detections, canaries []detect.Detection) string {
	return detect.SummarizeDetections(append(canaries, detections...))
}

// hostOf returns only the host, since upstream URLs can carry credentials.
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// extractModel pulls the model name from the request body.
func extractModel(body []byte) string {
	var parsed map[string]interface{}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ""
	}
	if m, ok := parsed["model"].(string); ok {
		return m
	}
	return ""
}

func firstRuleID(rules []policy.AppliedRule) string {
	if len(rules) == 0 {
		return ""
	}
	return rules[0].RuleID
}
