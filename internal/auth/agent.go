package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jobnestor/aigcp/internal/database"
	"golang.org/x/crypto/bcrypt"
)

const (
	// keyPrefixLen is the number of characters stored as the key prefix for lookup.
	keyPrefixLen = 8
	// agentKeyPrefix is prepended to all agent API keys.
	agentKeyPrefix = "aigcp_"
)

// AgentService manages agent lifecycle: create, rotate, revoke, authenticate.
type AgentService struct {
	store database.Store
}

// NewAgentService creates a new AgentService.
func NewAgentService(store database.Store) *AgentService {
	return &AgentService{store: store}
}

// CreateAgent creates a new agent and returns the agent record + raw API key.
// The raw key is only returned once; it is stored as a bcrypt hash.
func (s *AgentService) CreateAgent(ctx context.Context, name, description string, scopes []string) (*database.Agent, string, error) {
	rawKey, err := generateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("generating key: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(rawKey), bcrypt.DefaultCost)
	if err != nil {
		return nil, "", fmt.Errorf("hashing key: %w", err)
	}

	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return nil, "", fmt.Errorf("marshaling scopes: %w", err)
	}

	now := time.Now().UTC()
	agent := &database.Agent{
		ID:          uuid.New().String(),
		Name:        name,
		Description: description,
		KeyHash:     string(hash),
		KeyPrefix:   rawKey[:keyPrefixLen],
		Scopes:      string(scopesJSON),
		Active:      true,
		CreatedAt:   now,
		RotatedAt:   now,
	}

	if err := s.store.CreateAgent(ctx, agent); err != nil {
		return nil, "", fmt.Errorf("storing agent: %w", err)
	}

	return agent, rawKey, nil
}

// RotateKey generates a new API key for an agent. Returns the new raw key.
func (s *AgentService) RotateKey(ctx context.Context, agentID string) (string, error) {
	agent, err := s.store.GetAgent(ctx, agentID)
	if err != nil {
		return "", fmt.Errorf("fetching agent: %w", err)
	}
	if !agent.Active {
		return "", fmt.Errorf("agent is revoked")
	}

	rawKey, err := generateAPIKey()
	if err != nil {
		return "", fmt.Errorf("generating key: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(rawKey), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hashing key: %w", err)
	}

	agent.KeyHash = string(hash)
	agent.KeyPrefix = rawKey[:keyPrefixLen]
	agent.RotatedAt = time.Now().UTC()

	if err := s.store.UpdateAgent(ctx, agent); err != nil {
		return "", fmt.Errorf("updating agent: %w", err)
	}

	return rawKey, nil
}

// Revoke deactivates an agent, invalidating its API key.
func (s *AgentService) Revoke(ctx context.Context, agentID string) error {
	agent, err := s.store.GetAgent(ctx, agentID)
	if err != nil {
		return fmt.Errorf("fetching agent: %w", err)
	}
	agent.Active = false
	return s.store.UpdateAgent(ctx, agent)
}

// Authenticate verifies a raw API key and returns the corresponding Principal.
func (s *AgentService) Authenticate(ctx context.Context, rawKey string) (*Principal, error) {
	if len(rawKey) < keyPrefixLen {
		return nil, fmt.Errorf("invalid key format")
	}

	prefix := rawKey[:keyPrefixLen]
	agent, err := s.store.GetAgentByKeyPrefix(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("agent not found")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(agent.KeyHash), []byte(rawKey)); err != nil {
		return nil, fmt.Errorf("invalid key")
	}

	var scopes []string
	if err := json.Unmarshal([]byte(agent.Scopes), &scopes); err != nil {
		scopes = nil
	}

	return &Principal{
		Type:   PrincipalAgent,
		ID:     agent.ID,
		Name:   agent.Name,
		Scopes: scopes,
	}, nil
}

// ListAgents returns all agents.
func (s *AgentService) ListAgents(ctx context.Context) ([]database.Agent, error) {
	return s.store.ListAgents(ctx)
}

// GetAgent returns a single agent by ID.
func (s *AgentService) GetAgent(ctx context.Context, id string) (*database.Agent, error) {
	return s.store.GetAgent(ctx, id)
}

// generateAPIKey creates a cryptographically random API key.
func generateAPIKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Format: aigcp_ + 64 hex chars
	key := agentKeyPrefix + hex.EncodeToString(b)
	return key, nil
}

// ParseScopes converts a comma-separated scope string to a slice.
func ParseScopes(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	scopes := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			scopes = append(scopes, p)
		}
	}
	return scopes
}
