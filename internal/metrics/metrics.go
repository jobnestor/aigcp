// Package metrics exposes Prometheus counters for the gateway.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Counters tracked across the gateway lifecycle.
var (
	RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "aigcp",
		Name:      "requests_total",
		Help:      "Total gateway requests by decision.",
	}, []string{"decision", "endpoint"})

	DetectionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "aigcp",
		Name:      "detections_total",
		Help:      "Total detections by type and name.",
	}, []string{"dtype", "name"})

	ApprovalsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "aigcp",
		Name:      "approvals_total",
		Help:      "Approval requests by status.",
	}, []string{"status"})

	UpstreamErrorsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "aigcp",
		Name:      "upstream_errors_total",
		Help:      "Total upstream proxy errors.",
	})

	ActiveAgents = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "aigcp",
		Name:      "active_agents",
		Help:      "Number of active agent accounts.",
	})
)

// RecordRequest increments the request counter for a decision.
func RecordRequest(decision, endpoint string) {
	RequestsTotal.WithLabelValues(decision, endpoint).Inc()
}

// RecordDetection increments detection counters.
func RecordDetection(dtype, name string) {
	DetectionsTotal.WithLabelValues(dtype, name).Inc()
}

// RecordApproval increments the approval counter.
func RecordApproval(status string) {
	ApprovalsTotal.WithLabelValues(status).Inc()
}

// RecordUpstreamError increments the upstream error counter.
func RecordUpstreamError() {
	UpstreamErrorsTotal.Inc()
}
