package detect

import (
	"fmt"
	"sort"
	"strings"
)

// Redact replaces all detected entities in text with [REDACTED:<name>] placeholders.
// Overlapping detections become one placeholder covering all of them, named
// after the longest.
func Redact(text string, detections []Detection) string {
	if len(detections) == 0 {
		return text
	}

	sorted := make([]Detection, len(detections))
	copy(sorted, detections)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Start < sorted[j].Start
	})

	var out strings.Builder
	pos := 0
	for i := 0; i < len(sorted); {
		longest := sorted[i]
		start, end := longest.Start, longest.End
		for i++; i < len(sorted) && sorted[i].Start < end; i++ {
			d := sorted[i]
			end = max(end, d.End)
			if d.End-d.Start > longest.End-longest.Start {
				longest = d
			}
		}
		start, end = max(start, pos), min(end, len(text))
		if start >= end {
			continue
		}
		out.WriteString(text[pos:start])
		fmt.Fprintf(&out, "[REDACTED:%s]", longest.Name)
		pos = end
	}
	out.WriteString(text[pos:])
	return out.String()
}

// SummarizeDetections creates a human-readable summary of detections.
func SummarizeDetections(detections []Detection) string {
	if len(detections) == 0 {
		return ""
	}
	counts := make(map[string]int)
	for _, d := range detections {
		key := fmt.Sprintf("%s:%s", d.Type, d.Name)
		counts[key]++
	}
	summary := ""
	for k, v := range counts {
		if summary != "" {
			summary += ", "
		}
		summary += fmt.Sprintf("%s(%d)", k, v)
	}
	return summary
}
