package database

import (
	"context"
	"time"
)

// Canary is a decoy credential planted for one agent. Only hashes are stored.
type Canary struct {
	ID         string
	AgentID    string
	AgentName  string
	Label      string // where it was planted
	KeyHash    string
	SecretHash string
	CreatedAt  time.Time
}

func (s *SQLiteStore) CreateCanary(ctx context.Context, c *Canary) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO canaries (id, agent_id, agent_name, label, key_hash, secret_hash, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.AgentID, c.AgentName, c.Label, c.KeyHash, c.SecretHash,
		c.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) ListCanaries(ctx context.Context) ([]Canary, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, agent_id, agent_name, label, key_hash, secret_hash, created_at
		 FROM canaries ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var canaries []Canary
	for rows.Next() {
		var c Canary
		var createdAt string
		if err := rows.Scan(&c.ID, &c.AgentID, &c.AgentName, &c.Label,
			&c.KeyHash, &c.SecretHash, &createdAt); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		canaries = append(canaries, c)
	}
	return canaries, rows.Err()
}
