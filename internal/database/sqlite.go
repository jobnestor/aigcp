package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO required)
)

// SQLiteStore implements Store using SQLite.
type SQLiteStore struct {
	db *sql.DB
}

// NewSQLiteStore opens a SQLite database and returns a Store implementation.
func NewSQLiteStore(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dsn+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("opening sqlite: %w", err)
	}
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("pinging sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite best practice
	return &SQLiteStore{db: db}, nil
}

// DB returns the underlying *sql.DB for health checks.
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// --- Agents ---

func (s *SQLiteStore) CreateAgent(ctx context.Context, agent *Agent) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO agents (id, name, description, key_hash, key_prefix, scopes, active, created_at, rotated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agent.ID, agent.Name, agent.Description, agent.KeyHash, agent.KeyPrefix,
		agent.Scopes, agent.Active, agent.CreatedAt.UTC().Format(time.RFC3339),
		agent.RotatedAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) GetAgent(ctx context.Context, id string) (*Agent, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, key_hash, key_prefix, scopes, active, created_at, rotated_at
		 FROM agents WHERE id = ?`, id)
	return scanAgent(row)
}

func (s *SQLiteStore) GetAgentByKeyPrefix(ctx context.Context, prefix string) (*Agent, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, key_hash, key_prefix, scopes, active, created_at, rotated_at
		 FROM agents WHERE key_prefix = ? AND active = 1`, prefix)
	return scanAgent(row)
}

func (s *SQLiteStore) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, description, key_hash, key_prefix, scopes, active, created_at, rotated_at
		 FROM agents ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []Agent
	for rows.Next() {
		a, err := scanAgentRows(rows)
		if err != nil {
			return nil, err
		}
		agents = append(agents, *a)
	}
	return agents, rows.Err()
}

func (s *SQLiteStore) UpdateAgent(ctx context.Context, agent *Agent) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE agents SET name=?, description=?, key_hash=?, key_prefix=?, scopes=?, active=?, rotated_at=?
		 WHERE id=?`,
		agent.Name, agent.Description, agent.KeyHash, agent.KeyPrefix,
		agent.Scopes, agent.Active, agent.RotatedAt.UTC().Format(time.RFC3339), agent.ID)
	return err
}

func scanAgent(row *sql.Row) (*Agent, error) {
	var a Agent
	var createdAt, rotatedAt string
	var active int
	err := row.Scan(&a.ID, &a.Name, &a.Description, &a.KeyHash, &a.KeyPrefix,
		&a.Scopes, &active, &createdAt, &rotatedAt)
	if err != nil {
		return nil, err
	}
	a.Active = active == 1
	a.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	a.RotatedAt, _ = time.Parse(time.RFC3339, rotatedAt)
	return &a, nil
}

func scanAgentRows(rows *sql.Rows) (*Agent, error) {
	var a Agent
	var createdAt, rotatedAt string
	var active int
	err := rows.Scan(&a.ID, &a.Name, &a.Description, &a.KeyHash, &a.KeyPrefix,
		&a.Scopes, &active, &createdAt, &rotatedAt)
	if err != nil {
		return nil, err
	}
	a.Active = active == 1
	a.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	a.RotatedAt, _ = time.Parse(time.RFC3339, rotatedAt)
	return &a, nil
}

// --- Admin users ---

func (s *SQLiteStore) CreateAdminUser(ctx context.Context, user *AdminUser) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO admin_users (id, username, password_hash, created_at)
		 VALUES (?, ?, ?, ?)`,
		user.ID, user.Username, user.PasswordHash,
		user.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) GetAdminUserByUsername(ctx context.Context, username string) (*AdminUser, error) {
	var u AdminUser
	var createdAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, created_at FROM admin_users WHERE username = ?`,
		username).Scan(&u.ID, &u.Username, &u.PasswordHash, &createdAt)
	if err != nil {
		return nil, err
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	return &u, nil
}

func (s *SQLiteStore) UpdateAdminUser(ctx context.Context, u *AdminUser) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE admin_users SET password_hash = ? WHERE id = ?`,
		u.PasswordHash, u.ID)
	return err
}

// --- Policies ---

func (s *SQLiteStore) CreatePolicy(ctx context.Context, p *PolicyRecord) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO policies (id, name, description, priority, enabled, source, rules_yaml, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Description, p.Priority, p.Enabled, p.Source, p.RulesYAML,
		p.CreatedAt.UTC().Format(time.RFC3339), p.UpdatedAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) GetPolicy(ctx context.Context, id string) (*PolicyRecord, error) {
	var p PolicyRecord
	var createdAt, updatedAt string
	var enabled int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, priority, enabled, source, rules_yaml, created_at, updated_at
		 FROM policies WHERE id = ?`, id).Scan(
		&p.ID, &p.Name, &p.Description, &p.Priority, &enabled, &p.Source,
		&p.RulesYAML, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	p.Enabled = enabled == 1
	p.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	p.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
	return &p, nil
}

func (s *SQLiteStore) ListPolicies(ctx context.Context) ([]PolicyRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, description, priority, enabled, source, rules_yaml, created_at, updated_at
		 FROM policies ORDER BY priority ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []PolicyRecord
	for rows.Next() {
		var p PolicyRecord
		var createdAt, updatedAt string
		var enabled int
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Priority, &enabled,
			&p.Source, &p.RulesYAML, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		p.Enabled = enabled == 1
		p.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		p.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

func (s *SQLiteStore) UpdatePolicy(ctx context.Context, p *PolicyRecord) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE policies SET name=?, description=?, priority=?, enabled=?, rules_yaml=?, updated_at=?
		 WHERE id=?`,
		p.Name, p.Description, p.Priority, p.Enabled, p.RulesYAML,
		p.UpdatedAt.UTC().Format(time.RFC3339), p.ID)
	return err
}

func (s *SQLiteStore) DeletePolicy(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM policies WHERE id = ?`, id)
	return err
}

// --- Approval Requests ---

func (s *SQLiteStore) CreateApprovalRequest(ctx context.Context, req *ApprovalRequest) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO approval_requests (id, principal_type, principal_id, request_type, request_summary,
		 policy_rule_id, status, created_at, request_body)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		req.ID, req.PrincipalType, req.PrincipalID, req.RequestType, req.RequestSummary,
		req.PolicyRuleID, req.Status, req.CreatedAt.UTC().Format(time.RFC3339), req.RequestBody)
	return err
}

func (s *SQLiteStore) GetApprovalRequest(ctx context.Context, id string) (*ApprovalRequest, error) {
	var r ApprovalRequest
	var createdAt string
	var decidedAt sql.NullString
	var approverID sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, principal_type, principal_id, request_type, request_summary,
		 policy_rule_id, status, approver_id, decided_at, created_at, request_body
		 FROM approval_requests WHERE id = ?`, id).Scan(
		&r.ID, &r.PrincipalType, &r.PrincipalID, &r.RequestType, &r.RequestSummary,
		&r.PolicyRuleID, &r.Status, &approverID, &decidedAt, &createdAt, &r.RequestBody)
	if err != nil {
		return nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	if approverID.Valid {
		r.ApproverID = &approverID.String
	}
	if decidedAt.Valid {
		t, _ := time.Parse(time.RFC3339, decidedAt.String)
		r.DecidedAt = &t
	}
	return &r, nil
}

func (s *SQLiteStore) ListApprovalRequests(ctx context.Context, status string) ([]ApprovalRequest, error) {
	query := `SELECT id, principal_type, principal_id, request_type, request_summary,
		 policy_rule_id, status, approver_id, decided_at, created_at, request_body
		 FROM approval_requests`
	var args []interface{}
	if status != "" {
		query += " WHERE status = ?"
		args = append(args, status)
	}
	query += " ORDER BY created_at DESC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []ApprovalRequest
	for rows.Next() {
		var r ApprovalRequest
		var createdAt string
		var decidedAt sql.NullString
		var approverID sql.NullString
		if err := rows.Scan(&r.ID, &r.PrincipalType, &r.PrincipalID, &r.RequestType,
			&r.RequestSummary, &r.PolicyRuleID, &r.Status, &approverID, &decidedAt,
			&createdAt, &r.RequestBody); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		if approverID.Valid {
			r.ApproverID = &approverID.String
		}
		if decidedAt.Valid {
			t, _ := time.Parse(time.RFC3339, decidedAt.String)
			r.DecidedAt = &t
		}
		results = append(results, r)
	}
	return results, rows.Err()
}

func (s *SQLiteStore) UpdateApprovalRequest(ctx context.Context, req *ApprovalRequest) error {
	var decidedAt *string
	if req.DecidedAt != nil {
		v := req.DecidedAt.UTC().Format(time.RFC3339)
		decidedAt = &v
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE approval_requests SET status=?, approver_id=?, decided_at=? WHERE id=?`,
		req.Status, req.ApproverID, decidedAt, req.ID)
	return err
}

// --- Audit Events ---

func (s *SQLiteStore) InsertAuditEvent(ctx context.Context, event *AuditEvent) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_events (id, trace_id, timestamp, principal_type, principal_id,
		 endpoint, method, model, decision, detections_summary, policy_trace,
		 prompt_hash, prompt_text, response_hash, response_text, upstream, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.TraceID, event.Timestamp.UTC().Format(time.RFC3339),
		event.PrincipalType, event.PrincipalID,
		event.Endpoint, event.Method, event.Model, event.Decision,
		event.DetectionsSummary, event.PolicyTrace,
		event.PromptHash, event.PromptText,
		event.ResponseHash, event.ResponseText, event.Upstream,
		event.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) GetAuditEvent(ctx context.Context, id string) (*AuditEvent, error) {
	var e AuditEvent
	var timestamp, createdAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, trace_id, timestamp, principal_type, principal_id, endpoint, method,
		 model, decision, detections_summary, policy_trace, prompt_hash, prompt_text,
		 response_hash, response_text, upstream, created_at
		 FROM audit_events WHERE id = ?`, id).Scan(
		&e.ID, &e.TraceID, &timestamp, &e.PrincipalType, &e.PrincipalID,
		&e.Endpoint, &e.Method, &e.Model, &e.Decision, &e.DetectionsSummary,
		&e.PolicyTrace, &e.PromptHash, &e.PromptText,
		&e.ResponseHash, &e.ResponseText, &e.Upstream, &createdAt)
	if err != nil {
		return nil, err
	}
	e.Timestamp, _ = time.Parse(time.RFC3339, timestamp)
	e.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	return &e, nil
}

func (s *SQLiteStore) SearchAuditEvents(ctx context.Context, params AuditSearchParams) ([]AuditEvent, int, error) {
	where := []string{"1=1"}
	var args []interface{}

	if params.PrincipalID != "" {
		where = append(where, "principal_id = ?")
		args = append(args, params.PrincipalID)
	}
	if params.PrincipalType != "" {
		where = append(where, "principal_type = ?")
		args = append(args, params.PrincipalType)
	}
	if params.Decision != "" {
		where = append(where, "decision = ?")
		args = append(args, params.Decision)
	}
	if params.StartDate != "" {
		where = append(where, "timestamp >= ?")
		args = append(args, params.StartDate)
	}
	if params.EndDate != "" {
		where = append(where, "timestamp <= ?")
		args = append(args, params.EndDate)
	}
	if params.RuleID != "" {
		where = append(where, "policy_trace LIKE ?")
		args = append(args, "%"+params.RuleID+"%")
	}
	if params.DetectionType != "" {
		where = append(where, "detections_summary LIKE ?")
		args = append(args, "%"+params.DetectionType+"%")
	}

	whereClause := strings.Join(where, " AND ")

	// Count total
	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM audit_events WHERE %s", whereClause)
	if err := s.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// Paginated results
	limit := params.Limit
	if limit <= 0 {
		limit = 50
	}
	query := fmt.Sprintf(
		`SELECT id, trace_id, timestamp, principal_type, principal_id, endpoint, method,
		 model, decision, detections_summary, policy_trace, prompt_hash, prompt_text,
		 response_hash, response_text, upstream, created_at
		 FROM audit_events WHERE %s ORDER BY timestamp DESC LIMIT ? OFFSET ?`,
		whereClause)
	args = append(args, limit, params.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var timestamp, createdAt string
		if err := rows.Scan(&e.ID, &e.TraceID, &timestamp, &e.PrincipalType,
			&e.PrincipalID, &e.Endpoint, &e.Method, &e.Model, &e.Decision,
			&e.DetectionsSummary, &e.PolicyTrace, &e.PromptHash, &e.PromptText,
			&e.ResponseHash, &e.ResponseText, &e.Upstream, &createdAt); err != nil {
			return nil, 0, err
		}
		e.Timestamp, _ = time.Parse(time.RFC3339, timestamp)
		e.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		events = append(events, e)
	}
	return events, total, rows.Err()
}

// --- Dashboard Stats ---

func (s *SQLiteStore) GetDashboardStats(ctx context.Context) (*DashboardStats, error) {
	stats := &DashboardStats{}
	since24h := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)

	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_events WHERE timestamp >= ?`, since24h).Scan(&stats.TotalRequests24h)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_events WHERE timestamp >= ? AND decision = 'deny'`, since24h).Scan(&stats.DenyCount24h)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM approval_requests WHERE status = 'pending'`).Scan(&stats.PendingApprovals)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM agents WHERE active = 1`).Scan(&stats.ActiveAgents)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM policies WHERE enabled = 1`).Scan(&stats.TotalPolicies)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM audit_events`).Scan(&stats.TotalAuditEvents)

	return stats, nil
}
