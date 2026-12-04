package auth

import (
	"log/slog"
	"net/http"
	"strings"
)

// Middleware provides HTTP middleware for authentication.
type Middleware struct {
	agentService   *AgentService
	sessionManager *SessionManager
}

// NewMiddleware creates a new auth middleware.
func NewMiddleware(agentService *AgentService, sessionManager *SessionManager) *Middleware {
	return &Middleware{
		agentService:   agentService,
		sessionManager: sessionManager,
	}
}

// RequireAuth returns middleware that requires either agent key or user session.
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := m.extractPrincipal(r)
		if err != nil {
			slog.Debug("auth failed", "error", err, "path", r.URL.Path)
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		ctx := ContextWithPrincipal(r.Context(), principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAdmin returns middleware that requires an admin user session.
func (m *Middleware) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := m.sessionManager.GetSessionFromRequest(r)
		if err != nil {
			http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
			return
		}
		if principal.Type != PrincipalUser {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ctx := ContextWithPrincipal(r.Context(), principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireScope returns middleware that checks if the principal has the given scope.
func (m *Middleware) RequireScope(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal := PrincipalFromContext(r.Context())
		if principal == nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if !principal.HasScope(scope) {
			http.Error(w, `{"error":"forbidden: missing scope `+scope+`"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireCSRF validates CSRF tokens on POST/PUT/DELETE requests.
func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if !ValidateCSRF(r) {
				http.Error(w, "CSRF validation failed", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// extractPrincipal tries Bearer token auth, then session cookie auth.
func (m *Middleware) extractPrincipal(r *http.Request) (*Principal, error) {
	// Try Bearer token (agent API key).
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		token := strings.TrimPrefix(authHeader, "Bearer ")
		return m.agentService.Authenticate(r.Context(), token)
	}

	// Try session cookie (admin user).
	return m.sessionManager.GetSessionFromRequest(r)
}
