// Package audit provides helpers for recording audit events.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/policy"
)

// Recorder wraps a Store and provides convenience methods for audit logging.
type Recorder struct {
	store database.Store
}

// NewRecorder creates a new audit Recorder.
func NewRecorder(store database.Store) *Recorder {
	return &Recorder{store: store}
}

// RecordInput describes a request that was evaluated.
type RecordInput struct {
	PrincipalType     string
	PrincipalID       string
	Endpoint          string
	Method            string
	Model             string
	Decision          string
	DetectionsSummary string
	PolicyTrace       []policy.AppliedRule
	Content           string // raw prompt/request body
	LogFull           bool   // whether to store full text or just hash
	Upstream          string // host the request is forwarded to, empty if it is not
}

// Record logs an audit event and returns it.
func (r *Recorder) Record(ctx context.Context, in RecordInput) (*database.AuditEvent, error) {
	traceID := uuid.New().String()
	promptHash := hashString(in.Content)

	traceJSON, _ := json.Marshal(in.PolicyTrace)

	event := &database.AuditEvent{
		ID:                uuid.New().String(),
		TraceID:           traceID,
		Timestamp:         time.Now().UTC(),
		PrincipalType:     in.PrincipalType,
		PrincipalID:       in.PrincipalID,
		Endpoint:          in.Endpoint,
		Method:            in.Method,
		Model:             in.Model,
		Decision:          in.Decision,
		DetectionsSummary: in.DetectionsSummary,
		PolicyTrace:       string(traceJSON),
		PromptHash:        promptHash,
		ResponseHash:      "",
		Upstream:          in.Upstream,
		CreatedAt:         time.Now().UTC(),
	}

	if in.LogFull {
		event.PromptText = &in.Content
	}

	if err := r.store.InsertAuditEvent(ctx, event); err != nil {
		return nil, err
	}
	return event, nil
}

// RecordResponse updates an audit event with response info.
func (r *Recorder) RecordResponse(ctx context.Context, traceID, responseContent, detectionsSummary string, logFull bool) {
	h := hashString(responseContent)
	// We can't easily update via the Store interface (no UpdateAuditEvent),
	// so we insert a follow-up event with the same trace ID.
	event := &database.AuditEvent{
		ID:           uuid.New().String(),
		TraceID:      traceID,
		Timestamp:    time.Now().UTC(),
		Endpoint:     "response",
		Decision:     "response",
		ResponseHash: h,
		CreatedAt:    time.Now().UTC(),

		DetectionsSummary: detectionsSummary,
	}
	if logFull {
		event.ResponseText = &responseContent
	}
	_ = r.store.InsertAuditEvent(ctx, event)
}

func hashString(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
