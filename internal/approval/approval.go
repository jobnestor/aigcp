// Package approval manages the human-in-the-loop approval workflow.
package approval

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jobnestor/aigcp/internal/database"
)

// Service manages approval requests.
type Service struct {
	store database.Store
}

// NewService creates a new approval Service.
func NewService(store database.Store) *Service {
	return &Service{store: store}
}

// Create submits a new approval request.
func (s *Service) Create(ctx context.Context, principalType, principalID, requestType, summary, policyRuleID, requestBody string) (*database.ApprovalRequest, error) {
	req := &database.ApprovalRequest{
		ID:             uuid.New().String(),
		PrincipalType:  principalType,
		PrincipalID:    principalID,
		RequestType:    requestType,
		RequestSummary: summary,
		PolicyRuleID:   policyRuleID,
		Status:         "pending",
		RequestBody:    requestBody,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.store.CreateApprovalRequest(ctx, req); err != nil {
		return nil, fmt.Errorf("creating approval request: %w", err)
	}
	return req, nil
}

// List returns approval requests, optionally filtered by status ("" = all).
func (s *Service) List(ctx context.Context, status string) ([]database.ApprovalRequest, error) {
	return s.store.ListApprovalRequests(ctx, status)
}

// Get returns a single approval request.
func (s *Service) Get(ctx context.Context, id string) (*database.ApprovalRequest, error) {
	return s.store.GetApprovalRequest(ctx, id)
}

// Decide approves or denies a pending request.
func (s *Service) Decide(ctx context.Context, id, approverID string, approved bool) (*database.ApprovalRequest, error) {
	req, err := s.store.GetApprovalRequest(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("fetching approval: %w", err)
	}
	if req.Status != "pending" {
		return nil, fmt.Errorf("approval already decided (status: %s)", req.Status)
	}
	if approved {
		req.Status = "approved"
	} else {
		req.Status = "denied"
	}
	req.ApproverID = &approverID
	now := time.Now().UTC()
	req.DecidedAt = &now
	if err := s.store.UpdateApprovalRequest(ctx, req); err != nil {
		return nil, fmt.Errorf("updating approval: %w", err)
	}
	return req, nil
}
