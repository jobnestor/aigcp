package detect

import (
	"fmt"
	"sort"
)

// Redact replaces all detected entities in text with [REDACTED:<name>] placeholders.
// Processes detections from end to start to preserve byte offsets.
func Redact(text string, detections []Detection) string {
	if len(detections) == 0 {
		return text
	}

	// Sort by start position descending so we can replace from end to start.
	sorted := make([]Detection, len(detections))
	copy(sorted, detections)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Start > sorted[j].Start
	})

	// Remove overlapping detections (keep the one that starts first / ends last).
	deduped := deduplicate(sorted)

	result := []byte(text)
	for _, d := range deduped {
		start := d.Start
		end := d.End
		if start < 0 {
			start = 0
		}
		if end > len(result) {
			end = len(result)
		}
		if start >= end {
			continue
		}
		replacement := fmt.Sprintf("[REDACTED:%s]", d.Name)
		result = append(result[:start], append([]byte(replacement), result[end:]...)...)
	}
	return string(result)
}

// deduplicate removes overlapping detections from a descending-sorted list.
func deduplicate(detections []Detection) []Detection {
	if len(detections) <= 1 {
		return detections
	}

	result := []Detection{detections[0]}
	for i := 1; i < len(detections); i++ {
		prev := result[len(result)-1]
		curr := detections[i]
		// Since sorted descending by start, curr.Start <= prev.Start.
		// Overlap if curr.End > prev.Start.
		if curr.End > prev.Start {
			continue // skip overlapping, keep the one already in result
		}
		result = append(result, curr)
	}
	return result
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
