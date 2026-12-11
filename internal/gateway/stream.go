package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/detect"
	"github.com/jobnestor/aigcp/internal/metrics"
	"github.com/jobnestor/aigcp/internal/policy"
)

// streamWindow is how much text is held back until what follows it is known,
// and how much released text is rescanned as context.
// shortcut: a match that needs more than this many bytes to be recognised can
// slip through; raise it if a detector ever needs longer context.
const streamWindow = 256

// streamText is one string a client assembles from many events, such as the
// content of a choice or the arguments of one tool call.
type streamText struct {
	text     []byte
	released int
	isArgs   bool
}

// streamPiece is the part of a streamText carried by one event.
type streamPiece struct {
	of         *streamText
	start, end int
}

// streamLine is one line of the SSE stream.
type streamLine struct {
	raw    []byte
	parsed interface{} // nil if the payload is not JSON
	pieces []streamPiece
}

// streamGuard scans an SSE response while it passes through, so that detected
// values are blocked or redacted before any part of them reaches the client.
type streamGuard struct {
	g         *Gateway
	w         http.ResponseWriter
	r         *http.Request
	resp      *http.Response
	principal *auth.Principal
	evalCtx   policy.EvalContext
	traceID   string

	queue    []streamLine
	texts    map[string]*streamText
	order    []*streamText
	last     *streamText
	pending  int  // text bytes queued
	nextScan int  // scan once pending reaches this
	hold     bool // texts are interleaved: release nothing until the end
	started  bool // headers are sent

	found    []detect.Detection
	canaries []detect.Detection
}

func (g *Gateway) streamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, traceID, model string, principal *auth.Principal) {
	s := &streamGuard{
		g: g, w: w, r: r, resp: resp, principal: principal, traceID: traceID,
		texts: make(map[string]*streamText), nextScan: 2 * streamWindow,
		evalCtx: policy.EvalContext{
			PrincipalType: string(principal.Type),
			PrincipalID:   principal.ID,
			PrincipalName: principal.Name,
			Model:         model,
			Provider:      g.routeFunc(model),
			Endpoint:      "/response",
		},
	}
	decision := s.run()
	metrics.RecordRequest(string(decision)+"_response", "/response")

	var content strings.Builder
	for _, t := range s.order {
		content.Write(t.text)
		content.WriteString("\n")
	}
	summary := auditSummary(s.found, s.canaries)
	if summary != "" {
		slog.Warn("detections in streamed response", "principal", principal.Name, "decision", decision, "summary", summary)
	}
	if traceID != "" {
		g.audit.RecordResponse(r.Context(), traceID, content.String(), summary, g.logFull)
	}
}

func (s *streamGuard) run() policy.Action {
	decision := policy.ActionAllow
	in := bufio.NewReader(s.resp.Body)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			s.add(line)
		}
		if err != nil && err != io.EOF {
			slog.Error("stream read error", "error", err)
		}
		if err == nil && s.pending < s.nextScan {
			continue
		}
		switch s.scan(err != nil) {
		case policy.ActionDeny:
			s.deny()
			return policy.ActionDeny
		case policy.ActionRedact:
			decision = policy.ActionRedact
		}
		if err != nil {
			return decision
		}
	}
}

// add queues a line and appends its text to the strings it belongs to.
func (s *streamGuard) add(raw []byte) {
	line := streamLine{raw: raw}
	if data, ok := bytes.CutPrefix(raw, []byte("data:")); ok {
		data = bytes.TrimSpace(data)
		collect := func(path, text string) string {
			line.pieces = append(line.pieces, s.append(path, text))
			return text
		}
		if parsed, err := parseJSON(data); err == nil {
			line.parsed = parsed
			walkEvent(parsed, collect)
		} else if len(data) > 0 && string(data) != "[DONE]" {
			collect("raw", string(data))
		}
	}
	s.queue = append(s.queue, line)
}

func (s *streamGuard) append(path, text string) streamPiece {
	t := s.texts[path]
	if t == nil {
		t = &streamText{isArgs: strings.HasSuffix(path, "/arguments")}
		s.texts[path] = t
		s.order = append(s.order, t)
	} else if t != s.last {
		s.hold = true // cannot tell when any of the texts is complete
	}
	s.last = t
	start := len(t.text)
	t.text = append(t.text, text...)
	s.pending += len(text)
	return streamPiece{t, start, len(t.text)}
}

// scan checks all queued text and sends the lines that are safe to release.
func (s *streamGuard) scan(final bool) policy.Action {
	decision := policy.ActionAllow
	found := make(map[*streamText][]detect.Detection)
	redact := make(map[*streamText]bool)
	for _, t := range s.order {
		if t.released == len(t.text) {
			continue
		}
		window := t.window()
		ctx := s.evalCtx
		ctx.Content = window
		ctx.Detections = t.detect(s.g.detector, window)
		result := s.g.policyLoader.Evaluate(ctx)
		if c := s.g.findCanaries(s.r.Context(), window, s.principal, "response"); len(c) > 0 {
			s.canaries = append(s.canaries, c...)
			denyForCanary(result)
		}
		if result.Decision == policy.ActionDeny {
			s.found = append(s.found, ctx.Detections...)
			for _, d := range ctx.Detections {
				metrics.RecordDetection(string(d.Type), d.Name)
			}
			return policy.ActionDeny
		}
		if result.ShouldRedact && len(ctx.Detections) > 0 {
			decision = policy.ActionRedact
			redact[t] = true
		}
		// Offsets in found are relative to the whole text.
		base := len(t.text) - len(window)
		for _, d := range detect.Merge(ctx.Detections) {
			d.Start += base
			d.End += base
			found[t] = append(found[t], d)
		}
	}

	n := s.releasable(found, final)
	for _, line := range s.queue[:n] {
		s.send(line, found, redact)
		for _, p := range line.pieces {
			for _, d := range found[p.of] {
				if d.Start >= p.start && d.Start < p.end {
					s.found = append(s.found, d)
					metrics.RecordDetection(string(d.Type), d.Name)
				}
			}
			p.of.released = p.end
			s.pending -= p.end - p.start
		}
	}
	s.queue = s.queue[n:]
	s.nextScan = 2 * max(s.pending, streamWindow) // doubling keeps long unbroken values cheap
	if f, ok := s.w.(http.Flusher); ok && n > 0 {
		f.Flush()
	}
	return decision
}

// releasable returns how many queued lines can be sent: those followed by
// enough text, and never splitting a detected value that may still be growing.
func (s *streamGuard) releasable(found map[*streamText][]detect.Detection, final bool) int {
	n := len(s.queue)
	if final {
		return n
	}
	if s.hold {
		return 0
	}
	for i, line := range s.queue {
		for _, p := range line.pieces {
			if p.of == s.last && p.end > len(p.of.text)-streamWindow {
				n = min(n, i)
			}
		}
	}
	for again := true; again; {
		again = false
		for i, line := range s.queue[:n] {
			for _, p := range line.pieces {
				for _, d := range found[p.of] {
					if d.Start < p.end && d.End > p.start && !s.endsBefore(p.of, d.End, n) {
						n, again = i, true
					}
				}
			}
			if again {
				break
			}
		}
	}
	return n
}

// endsBefore reports whether text up to offset is carried by the first n lines.
func (s *streamGuard) endsBefore(t *streamText, offset, n int) bool {
	for i := n - 1; i >= 0; i-- {
		for _, p := range s.queue[i].pieces {
			if p.of == t {
				return p.end >= offset
			}
		}
	}
	return false
}

func (s *streamGuard) send(line streamLine, found map[*streamText][]detect.Detection, redact map[*streamText]bool) {
	if !s.started {
		s.started = true
		for k, vals := range s.resp.Header {
			s.w.Header()[k] = vals
		}
		s.w.Header().Del("Content-Length")
		s.w.Header().Set("X-Aigcp-Decision", "allow")
		s.w.Header().Set("X-Aigcp-Trace", s.traceID)
		s.w.WriteHeader(s.resp.StatusCode)
	}

	changed := false
	i := 0
	replace := func(_, text string) string {
		p := line.pieces[i]
		i++
		if !redact[p.of] {
			return text
		}
		out := redactPiece(text, p, found[p.of])
		changed = changed || out != text
		return out
	}
	var payload []byte
	if line.parsed != nil {
		walkEvent(line.parsed, replace)
		payload, _ = json.Marshal(line.parsed) // cannot fail for parsed JSON
	} else if len(line.pieces) > 0 {
		payload = []byte(replace("", string(line.pieces[0].of.text[line.pieces[0].start:line.pieces[0].end])))
	}
	if changed {
		fmt.Fprintf(s.w, "data: %s\n", payload)
		return
	}
	s.w.Write(line.raw)
}

// deny refuses the response: with a 403 if nothing was sent yet, otherwise
// with an error event in place of the rest of the stream.
func (s *streamGuard) deny() {
	slog.Warn("streamed response denied by policy", "principal", s.principal.Name)
	if s.started {
		fmt.Fprintf(s.w, "\ndata: {\"error\":{\"message\":\"upstream response blocked by policy\",\"type\":\"policy_denied\",\"trace\":%q}}\n\n", s.traceID)
		return
	}
	s.w.Header().Set("Content-Type", "application/json")
	s.w.Header().Set("X-Aigcp-Decision", "deny")
	s.w.Header().Set("X-Aigcp-Trace", s.traceID)
	s.w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(s.w).Encode(map[string]interface{}{
		"error":      "upstream response blocked by policy",
		"trace":      s.traceID,
		"detections": detect.SummarizeDetections(s.found),
	})
}

// argEscapes blanks JSON escapes without moving offsets, so that the "n" of
// "\n" is not read as part of the value after it.
var argEscapes = strings.NewReplacer(`\\`, "\x00\x00", `\n`, "\x00\x00", `\r`, "\x00\x00",
	`\t`, "\x00\x00", `\"`, "\x00\x00", `\b`, "\x00\x00", `\f`, "\x00\x00")

// window returns the unreleased text plus some released context before it.
func (t *streamText) window() string {
	w := string(t.text[max(0, t.released-streamWindow):])
	if t.isArgs {
		w = argEscapes.Replace(w)
	}
	return w
}

// detect returns detections that touch unreleased text.
func (t *streamText) detect(reg *detect.Registry, window string) []detect.Detection {
	base := len(t.text) - len(window)
	var out []detect.Detection
	for _, d := range reg.DetectAll(window) {
		if base+d.End <= t.released {
			continue
		}
		// A bare JSON number is not text, and replacing it would break the JSON.
		if t.isArgs && strings.Trim(d.Value, "0123456789+-. ") == "" && !inJSONString(t.text[:base+d.End]) {
			continue
		}
		out = append(out, d)
	}
	return out
}

// inJSONString reports whether JSON text stops inside a string.
func inJSONString(text []byte) bool {
	in := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			in = !in
		}
	}
	return in
}

// redactPiece redacts one event's share of the text. The event in which a
// detected value starts gets the placeholder, later ones just lose their part.
func redactPiece(text string, p streamPiece, merged []detect.Detection) string {
	var out strings.Builder
	pos := p.start
	for _, d := range merged {
		if d.End <= pos || d.Start >= p.end {
			continue
		}
		if d.Start >= p.start {
			out.WriteString(text[pos-p.start : d.Start-p.start])
			out.WriteString(detect.Placeholder(d))
		}
		pos = min(d.End, p.end)
	}
	out.WriteString(text[pos-p.start:])
	return out.String()
}

// walkEvent visits the text in one event. Metadata next to "choices" is
// repeated in every event and is not part of the answer.
func walkEvent(v interface{}, fn func(path, text string) string) {
	if m, ok := v.(map[string]interface{}); ok {
		if choices, ok := m["choices"].([]interface{}); ok && len(choices) > 0 {
			v = choices
		}
	}
	walkPaths(v, "", fn)
}

// walkPaths is mapText for stream events: it also names the string each
// fragment belongs to, and treats tool arguments as fragments, not as JSON.
func walkPaths(v interface{}, path string, fn func(path, text string) string) interface{} {
	switch t := v.(type) {
	case string:
		if t != "" {
			return fn(path, t)
		}
	case []interface{}:
		for i := range t {
			var key interface{} = i
			if m, ok := t[i].(map[string]interface{}); ok && m["index"] != nil {
				key = m["index"]
			}
			t[i] = walkPaths(t[i], fmt.Sprintf("%s/%v", path, key), fn)
		}
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			if !opaqueKeys[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			t[k] = walkPaths(t[k], path+"/"+k, fn)
		}
	}
	return v
}
