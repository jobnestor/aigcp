// Package database defines the Store interface for all persistence operations.
// Implementations are swappable (SQLite now, Postgres later).
package database

import (
	"context"
	"time"
)

// Store is the interface for all database operations.
type Store interface {
	// Agents
	CreateAgent(ctx context.Context, agent *Agent) error
	GetAgent(ctx context.Context, id string) (*Agent, error)
	ListAgents(ctx context.Context) ([]Agent, error)
	UpdateAgent(ctx context.Context, agent *Agent) error
	GetAgentByKeyPrefix(ctx context.Context, prefix string) (*Agent, error)

	// Admin users
	CreateAdminUser(ctx context.Context, user *AdminUser) error
	GetAdminUserByUsername(ctx context.Context, username string) (*AdminUser, error)
	UpdateAdminUser(ctx context.Context, user *AdminUser) error

	// Policies
	CreatePolicy(ctx context.Context, policy *PolicyRecord) error
	GetPolicy(ctx context.Context, id string) (*PolicyRecord, error)
	ListPolicies(ctx context.Context) ([]PolicyRecord, error)
	UpdatePolicy(ctx context.Context, policy *PolicyRecord) error
	DeletePolicy(ctx context.Context, id string) error

	// Approval requests
	CreateApprovalRequest(ctx context.Context, req *ApprovalRequest) error
	GetApprovalRequest(ctx context.Context, id string) (*ApprovalRequest, error)
	ListApprovalRequests(ctx context.Context, status string) ([]ApprovalRequest, error)
	UpdateApprovalRequest(ctx context.Context, req *ApprovalRequest) error

	// Audit events
	InsertAuditEvent(ctx context.Context, event *AuditEvent) error
	GetAuditEvent(ctx context.Context, id string) (*AuditEvent, error)
	SearchAuditEvents(ctx context.Context, params AuditSearchParams) ([]AuditEvent, int, error)

	// Canaries
	CreateCanary(ctx context.Context, canary *Canary) error
	ListCanaries(ctx context.Context) ([]Canary, error)

	// Stats
	GetDashboardStats(ctx context.Context) (*DashboardStats, error)

	// Lifecycle
	Close() error
}

// Agent represents an AI agent service account.
type Agent struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	KeyHash     string    `json:"-"`
	KeyPrefix   string    `json:"key_prefix"`
	Scopes      string    `json:"scopes"` // JSON array string
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
	RotatedAt   time.Time `json:"rotated_at"`
}

// AdminUser represents an admin user for the web UI.
type AdminUser struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// PolicyRecord stores a policy in the database.
type PolicyRecord struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Priority    int       `json:"priority"`
	Enabled     bool      `json:"enabled"`
	Source      string    `json:"source"`
	RulesYAML   string    `json:"rules_yaml"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ApprovalRequest represents a pending or resolved approval.
type ApprovalRequest struct {
	ID             string     `json:"id"`
	PrincipalType  string     `json:"principal_type"`
	PrincipalID    string     `json:"principal_id"`
	RequestType    string     `json:"request_type"`
	RequestSummary string     `json:"request_summary"`
	PolicyRuleID   string     `json:"policy_rule_id"`
	Status         string     `json:"status"`
	ApproverID     *string    `json:"approver_id,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	RequestBody    string     `json:"request_body,omitempty"`
}

// AuditEvent represents a single audit log entry.
type AuditEvent struct {
	ID                string     `json:"id"`
	TraceID           string     `json:"trace_id"`
	Timestamp         time.Time  `json:"timestamp"`
	PrincipalType     string     `json:"principal_type"`
	PrincipalID       string     `json:"principal_id"`
	Endpoint          string     `json:"endpoint"`
	Method            string     `json:"method"`
	Model             string     `json:"model"`
	Decision          string     `json:"decision"`
	DetectionsSummary string     `json:"detections_summary"`
	PolicyTrace       string     `json:"policy_trace"`
	PromptHash        string     `json:"prompt_hash"`
	PromptText        *string    `json:"prompt_text,omitempty"`
	ResponseHash      string     `json:"response_hash"`
	ResponseText      *string    `json:"response_text,omitempty"`
	Upstream          string     `json:"upstream"` // host it was forwarded to, empty if never sent
	CreatedAt         time.Time  `json:"created_at"`
}

// AuditSearchParams defines filtering criteria for audit event queries.
type AuditSearchParams struct {
	PrincipalID   string
	PrincipalType string
	Decision      string
	StartDate     string
	EndDate       string
	RuleID        string
	DetectionType string
	Offset        int
	Limit         int
}

// DashboardStats holds high-level statistics for the admin dashboard.
type DashboardStats struct {
	TotalRequests24h   int `json:"total_requests_24h"`
	DenyCount24h       int `json:"deny_count_24h"`
	PendingApprovals   int `json:"pending_approvals"`
	ActiveAgents       int `json:"active_agents"`
	TotalPolicies      int `json:"total_policies"`
	TotalAuditEvents   int `json:"total_audit_events"`
}
