// Package gateway implements the upstream proxy that enforces policies on
// AI agent requests before forwarding them to the LLM provider.
package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yourorg/aigcp/internal/approval"
	"github.com/yourorg/aigcp/internal/audit"
	"github.com/yourorg/aigcp/internal/auth"
	"github.com/yourorg/aigcp/internal/detect"
	"github.com/yourorg/aigcp/internal/policy"
)

// Gateway is the reverse-proxy handler for AI API traffic.
type Gateway struct {
	upstreamBaseURL string
	upstreamAPIKey  string
	httpClient      *http.Client
	detector        *detect.Registry
	policyLoader    *policy.Loader
	approvals       *approval.Service
	audit           *audit.Recorder
	logFull         bool
}

// New creates a new Gateway.
func New(upstreamBaseURL, upstreamAPIKey string, det *detect.Registry, pl *policy.Loader, ap *approval.Service, au *audit.Recorder, logFull bool) *Gateway {
	return &Gateway{
		upstreamBaseURL: strings.TrimRight(upstreamBaseURL, "/"),
		upstreamAPIKey:  upstreamAPIKey,
		httpClient:      &http.Client{Timeout: 120 * time.Second},
		detector:        det,
		policyLoader:    pl,
		approvals:       ap,
		audit:           au,
		logFull:         logFull,
	}
}

// ServeHTTP handles an incoming AI API request, enforcing policies before
// proxying to the upstream provider.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

	// Build evaluation context and run policies.
	evalCtx := policy.EvalContext{
		PrincipalType: string(principal.Type),
		PrincipalID:   principal.ID,
		PrincipalName: principal.Name,
		Model:         model,
		Provider:      g.upstreamBaseURL,
		Endpoint:      r.URL.Path,
		Detections:    detections,
		Content:       content,
	}
	result := g.policyLoader.Evaluate(evalCtx)

	// Log the audit event for the request decision.
	event, _ := g.audit.Record(r.Context(), audit.RecordInput{
		PrincipalType:     string(principal.Type),
		PrincipalID:       principal.ID,
		Endpoint:          r.URL.Path,
		Method:            r.Method,
		Model:             model,
		Decision:          string(result.Decision),
		DetectionsSummary: detectionsSummary,
		PolicyTrace:       result.AppliedRules,
		Content:           content,
		LogFull:           g.logFull,
	})
	traceID := ""
	if event != nil {
		traceID = event.TraceID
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
			firstRuleID(result.AppliedRules), string(body),
		)
		approvalID := ""
		if err == nil {
			approvalID = apReq.ID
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

	// Redact if needed.
	forwardBody := body
	if result.ShouldRedact && len(detections) > 0 {
		redacted := detect.Redact(content, detections)
		// Replace the content in the original JSON body.
		forwardBody = replaceContent(body, redacted)
		slog.Info("content redacted", "principal", principal.Name, "detections", detectionsSummary)
	}

	// Forward to upstream.
	g.proxyRequest(w, r, forwardBody, principal, model, traceID, detectionsSummary, result.AppliedRules)
}

// proxyRequest forwards the (possibly redacted) request to the upstream LLM
// provider and streams the response back.
func (g *Gateway) proxyRequest(w http.ResponseWriter, r *http.Request, body []byte, principal *auth.Principal, model, traceID, detectionsSummary string, appliedRules []policy.AppliedRule) {
	upstreamURL := g.upstreamBaseURL + r.URL.Path
	if r.URL.RawQuery != "" {
		upstreamURL += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, `{"error":"creating upstream request"}`, http.StatusInternalServerError)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.upstreamAPIKey)
	// Forward select headers.
	for _, h := range []string{"Accept", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		slog.Error("upstream request failed", "error", err)
		http.Error(w, `{"error":"upstream request failed"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Read response body for detection + audit.
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		http.Error(w, `{"error":"reading upstream response"}`, http.StatusBadGateway)
		return
	}

	// Scan response for secrets/PII.
	respContent := extractContent(respBody)
	respDetections := g.detector.DetectAll(respContent)
	if len(respDetections) > 0 {
		slog.Warn("detections in upstream response", "principal", principal.Name,
			"summary", detect.SummarizeDetections(respDetections))
		// Redact response too.
		redacted := detect.Redact(respContent, respDetections)
		respBody = replaceContent(respBody, redacted)
	}

	// Record response audit.
	if traceID != "" {
		g.audit.RecordResponse(r.Context(), traceID, respContent, g.logFull)
	}

	// Copy response headers and body.
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Aigcp-Decision", "allow")
	w.Header().Set("X-Aigcp-Trace", traceID)
	w.WriteHeader(resp.StatusCode)
	w.Write(respBody)
}

// extractContent pulls the text content out of an OpenAI-style chat completion
// request or response body.
func extractContent(body []byte) string {
	var parsed map[string]interface{}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return string(body)
	}

	var sb strings.Builder

	// Request: messages[].content
	if msgs, ok := parsed["messages"].([]interface{}); ok {
		for _, m := range msgs {
			if msg, ok := m.(map[string]interface{}); ok {
				if c, ok := msg["content"].(string); ok {
					sb.WriteString(c)
					sb.WriteString("\n")
				}
			}
		}
	}

	// Response: choices[].message.content
	if choices, ok := parsed["choices"].([]interface{}); ok {
		for _, ch := range choices {
			if choice, ok := ch.(map[string]interface{}); ok {
				if msg, ok := choice["message"].(map[string]interface{}); ok {
					if c, ok := msg["content"].(string); ok {
						sb.WriteString(c)
						sb.WriteString("\n")
					}
				}
			}
		}
	}

	// Fallback: prompt field (completions API).
	if p, ok := parsed["prompt"].(string); ok {
		sb.WriteString(p)
	}

	if sb.Len() == 0 {
		return string(body)
	}
	return sb.String()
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

// replaceContent replaces the string content fields in a JSON body with new text.
// This is a simple approach: re-marshal with replaced content fields.
func replaceContent(body []byte, newContent string) []byte {
	var parsed map[string]interface{}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return []byte(newContent)
	}

	// Replace messages[].content.
	if msgs, ok := parsed["messages"].([]interface{}); ok {
		for i, m := range msgs {
			if msg, ok := m.(map[string]interface{}); ok {
				if _, isStr := msg["content"].(string); isStr {
					msg["content"] = newContent
					msgs[i] = msg
				}
			}
		}
		parsed["messages"] = msgs
	}

	out, err := json.Marshal(parsed)
	if err != nil {
		return body
	}
	return out
}

func firstRuleID(rules []policy.AppliedRule) string {
	if len(rules) == 0 {
		return ""
	}
	return rules[0].RuleID
}
