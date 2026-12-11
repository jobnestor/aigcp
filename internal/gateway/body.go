package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/jobnestor/aigcp/internal/detect"
)

// opaqueKeys hold protocol values, not text an agent wrote. Their random IDs
// would trip the entropy detector.
var opaqueKeys = map[string]bool{
	"id": true, "tool_call_id": true, "object": true, "model": true,
	"role": true, "type": true, "finish_reason": true, "logprobs": true,
	"system_fingerprint": true, "service_tier": true,
	"data": true, "file_data": true, // base64 media in content parts
}

// extractContent returns all text in a request or response body, one field per
// line: messages, content parts, tool calls, tool definitions and so on.
// A body that is not JSON, or has no text fields, is returned as is.
func extractContent(body []byte) string {
	parsed, err := parseJSON(body)
	if err != nil {
		return string(body)
	}
	var sb strings.Builder
	mapText(parsed, func(s string) string {
		sb.WriteString(s)
		sb.WriteString("\n")
		return s
	})
	if sb.Len() == 0 {
		return string(body)
	}
	return sb.String()
}

// redactBody replaces detected values in body, leaving its structure intact.
// Detections must come from extractContent(body): their offsets are mapped back
// to the field they came from.
func redactBody(body []byte, detections []detect.Detection) []byte {
	parsed, err := parseJSON(body)
	if err != nil {
		return []byte(detect.Redact(string(body), detections))
	}
	offset := 0
	parsed = mapText(parsed, func(s string) string {
		start, end := offset, offset+len(s)
		offset = end + 1 // the newline extractContent adds
		var local []detect.Detection
		for _, d := range detections {
			if d.Start < end && d.End > start {
				d.Start = max(d.Start-start, 0)
				d.End = min(d.End-start, len(s))
				local = append(local, d)
			}
		}
		return detect.Redact(s, local)
	})
	if offset == 0 { // no text fields: extractContent returned the raw body
		return []byte(detect.Redact(string(body), detections))
	}
	out, err := json.Marshal(parsed)
	if err != nil {
		// Unreachable for parsed JSON, but never fall back to the unredacted body.
		return []byte(`{}`)
	}
	return out
}

// mapText replaces every text field in v with fn(field), in a stable order.
func mapText(v interface{}, fn func(string) string) interface{} {
	return walkText(v, fn, true)
}

func walkText(v interface{}, fn func(string) string, skipOpaque bool) interface{} {
	switch t := v.(type) {
	case string:
		if t == "" || (skipOpaque && strings.HasPrefix(t, "data:") && strings.Contains(t, ";base64,")) {
			return t
		}
		return fn(t)
	case []interface{}:
		for i := range t {
			t[i] = walkText(t[i], fn, skipOpaque)
		}
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, isString := t[k].(string)
			switch {
			case skipOpaque && opaqueKeys[k] && (isString || k == "logprobs"):
				continue
			case k == "arguments" && isString:
				t[k] = walkArguments(t[k].(string), fn)
			case k == "input" || k == "arguments":
				// Tool input is agent-written throughout, so nothing is opaque.
				t[k] = walkText(t[k], fn, false)
			default:
				t[k] = walkText(t[k], fn, skipOpaque)
			}
		}
	}
	return v
}

// walkArguments handles tool-call arguments, which are JSON inside a string.
// Walking the inner values keeps the arguments parseable after redaction.
func walkArguments(args string, fn func(string) string) string {
	inner, err := parseJSON([]byte(args))
	if err != nil {
		return walkText(args, fn, false).(string)
	}
	changed := false
	inner = walkText(inner, func(s string) string {
		out := fn(s)
		changed = changed || out != s
		return out
	}, false)
	if !changed {
		return args
	}
	out, err := json.Marshal(inner)
	if err != nil {
		return "{}"
	}
	return string(out)
}

// parseJSON decodes a single JSON value, keeping numbers exactly as written.
func parseJSON(data []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}
