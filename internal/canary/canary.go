// Package canary plants decoy credentials and recognises them in traffic.
// Nothing legitimate uses a canary, so any sighting means an agent read
// something it should not have, or that the value leaked.
package canary

import (
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/detect"
)

const secretLen = 40 // same as a real AWS secret key

var (
	keyIDRe = regexp.MustCompile(`AKIA[A-Z2-7]{16}`)
	alnumRe = regexp.MustCompile(`[A-Za-z0-9]+`)
)

// Service creates and matches canaries.
type Service struct {
	store database.Store
}

// NewService creates a canary Service.
func NewService(store database.Store) *Service {
	return &Service{store: store}
}

// Planted is a new canary's values. They look like an AWS key pair but belong
// to no account, and cannot be recovered later.
type Planted struct {
	KeyID  string
	Secret string
}

// Create makes a canary for one agent. label says where it will be planted.
func (s *Service) Create(ctx context.Context, agentID, agentName, label string) (*Planted, error) {
	secret, err := randomAlnum(secretLen)
	if err != nil {
		return nil, fmt.Errorf("generating canary: %w", err)
	}
	p := &Planted{KeyID: "AKIA" + rand.Text()[:16], Secret: secret}
	err = s.store.CreateCanary(ctx, &database.Canary{
		ID:         uuid.New().String(),
		AgentID:    agentID,
		AgentName:  agentName,
		Label:      label,
		KeyHash:    detect.HashString(p.KeyID),
		SecretHash: detect.HashString(p.Secret),
		CreatedAt:  time.Now(),
	})
	if err != nil {
		return nil, fmt.Errorf("storing canary: %w", err)
	}
	return p, nil
}

// List returns all canaries, oldest first.
func (s *Service) List(ctx context.Context) ([]database.Canary, error) {
	return s.store.ListCanaries(ctx)
}

// Match returns the canaries whose key ID or secret appears in text.
func (s *Service) Match(ctx context.Context, text string) ([]database.Canary, error) {
	seen := make(map[string]bool)
	for _, v := range keyIDRe.FindAllString(text, -1) {
		seen[detect.HashString(v)] = true
	}
	for _, v := range alnumRe.FindAllString(text, -1) {
		if len(v) == secretLen {
			seen[detect.HashString(v)] = true
		}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	// Read on every match so a canary works as soon as the CLI creates it.
	all, err := s.store.ListCanaries(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing canaries: %w", err)
	}
	var hits []database.Canary
	for _, c := range all {
		if seen[c.KeyHash] || seen[c.SecretHash] {
			hits = append(hits, c)
		}
	}
	return hits, nil
}

func randomAlnum(n int) (string, error) {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b), nil
}
