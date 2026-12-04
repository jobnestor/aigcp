// Package auth provides authentication, authorization, and identity management.
package auth

import (
	"context"
)

// PrincipalType represents the type of authenticated entity.
type PrincipalType string

const (
	PrincipalUser  PrincipalType = "user"
	PrincipalAgent PrincipalType = "agent"
)

// Principal represents an authenticated entity (user or agent).
type Principal struct {
	Type   PrincipalType `json:"type"`
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Scopes []string      `json:"scopes"`
}

// HasScope checks whether the principal has the given scope.
func (p *Principal) HasScope(scope string) bool {
	for _, s := range p.Scopes {
		if s == scope || s == "admin:write" {
			return true
		}
	}
	return false
}

type contextKey string

const principalKey contextKey = "principal"

// ContextWithPrincipal stores a principal in the context.
func ContextWithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PrincipalFromContext retrieves the principal from the context.
// Returns nil if no principal is set.
func PrincipalFromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey).(*Principal)
	return p
}
