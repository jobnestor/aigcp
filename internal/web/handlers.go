// Package web implements the admin dashboard HTTP handlers.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/jobnestor/aigcp/internal/approval"
	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/policy"
)

//go:embed templates/*.html
var templatesFS embed.FS

// Server holds all dependencies for the admin web UI.
type Server struct {
	tmpl          *template.Template
	store         database.Store
	agentService  *auth.AgentService
	sessionMgr    *auth.SessionManager
	policyLoader  *policy.Loader
	approvals     *approval.Service
}

// NewServer creates the admin web server.
func NewServer(store database.Store, as *auth.AgentService, sm *auth.SessionManager, pl *policy.Loader, ap *approval.Service) (*Server, error) {
	funcMap := template.FuncMap{
		"trim": func(s string, n int) string {
			s = strings.TrimSpace(s)
			if len(s) > n {
				return s[:n] + "…"
			}
			return s
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
	}
	tmpl, err := template.New("").Funcs(funcMap).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{
		tmpl:         tmpl,
		store:        store,
		agentService: as,
		sessionMgr:   sm,
		policyLoader: pl,
		approvals:    ap,
	}, nil
}

// RegisterRoutes registers all admin routes on the given mux.
func (s *Server) RegisterRoutes(mux *http.ServeMux, authMW *auth.Middleware) {
	// Public: login page + login POST + logout.
	mux.HandleFunc("GET /admin/login", s.handleLoginPage)
	mux.HandleFunc("POST /admin/login", s.handleLogin)
	mux.HandleFunc("POST /admin/logout", s.handleLogout)

	// Protected admin pages — wrap each route with RequireAdmin.
	protect := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			authMW.RequireAdmin(h).ServeHTTP(w, r)
		})
	}
	protect("GET /admin", s.handleDashboard)
	protect("GET /admin/", s.handleDashboard)
	protect("GET /admin/password", s.handlePasswordPage)
	protect("POST /admin/password", s.handlePasswordChange)
	protect("GET /admin/onboarding", s.handleOnboarding)
	protect("GET /admin/agents", s.handleAgents)
	protect("POST /admin/agents/create", s.handleAgentCreate)
	protect("POST /admin/agents/rotate", s.handleAgentRotate)
	protect("POST /admin/agents/revoke", s.handleAgentRevoke)
	protect("GET /admin/policies", s.handlePolicies)
	protect("POST /admin/policies/import", s.handlePolicyImport)
	protect("GET /admin/policies/export", s.handlePolicyExport)
	protect("GET /admin/approvals", s.handleApprovals)
	protect("POST /admin/approvals/decide", s.handleApprovalDecide)
	protect("GET /admin/audit", s.handleAudit)
	protect("GET /admin/api/stats", s.handleAPIStats)
}

// --- Auth handlers ---

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "login.html", map[string]interface{}{"CSRF": token, "Error": "", "Nav": false})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF validation failed", http.StatusForbidden)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	user, err := s.store.GetAdminUserByUsername(r.Context(), username)
	if err != nil {
		token := auth.EnsureCSRFToken(w, r)
		s.render(w, "login.html", map[string]interface{}{"CSRF": token, "Error": "Invalid credentials", "Nav": false})
		return
	}
	if !checkPassword(user.PasswordHash, password) {
		token := auth.EnsureCSRFToken(w, r)
		s.render(w, "login.html", map[string]interface{}{"CSRF": token, "Error": "Invalid credentials", "Nav": false})
		return
	}
	s.sessionMgr.SetSessionCookie(w, user.ID, user.Username)
	// Force password change if still using the default.
	if password == "changeme" {
		http.Redirect(w, r, "/admin/password?forced=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// handleOnboarding shows a getting-started checklist with live status.
func (s *Server) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	principal := auth.PrincipalFromContext(ctx)

	// Step 1: password changed? (check if default "changeme" still matches)
	pwChanged := true
	if principal != nil {
		if user, err := s.store.GetAdminUserByUsername(ctx, principal.Name); err == nil {
			pwChanged = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte("changeme")) != nil
		}
	}

	// Step 2: policies loaded?
	policies := s.policyLoader.GetPolicies()

	// Step 3: agents exist?
	agents, _ := s.agentService.ListAgents(ctx)
	hasAgent := len(agents) > 0

	// Step 4: any traffic?
	stats, _ := s.store.GetDashboardStats(ctx)

	// Step 5: packs available?
	packs, _ := s.policyLoader.ListPacks()

	token := auth.EnsureCSRFToken(w, r)
	firstKey := ""
	if hasAgent && agents[0].KeyPrefix != "" {
		firstKey = agents[0].KeyPrefix + "…"
	}
	s.render(w, "onboarding.html", map[string]interface{}{
		"CSRF": token, "PwChanged": pwChanged, "PolicyCount": len(policies),
		"HasAgent": hasAgent, "AgentCount": len(agents), "FirstKey": firstKey,
		"TotalRequests": stats.TotalAuditEvents, "Packs": packs,
	})
}

// handlePasswordPage shows the change-password form.
func (s *Server) handlePasswordPage(w http.ResponseWriter, r *http.Request) {
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "password.html", map[string]interface{}{
		"CSRF": token, "Forced": r.URL.Query().Get("forced") == "1", "Error": "",
	})
}

// handlePasswordChange updates the admin password.
func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	principal := auth.PrincipalFromContext(r.Context())
	newPw := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")
	if newPw == "" || newPw != confirm {
		token := auth.EnsureCSRFToken(w, r)
		s.render(w, "password.html", map[string]interface{}{
			"CSRF": token, "Forced": true, "Error": "Passwords do not match or are empty",
		})
		return
	}
	if len(newPw) < 8 {
		token := auth.EnsureCSRFToken(w, r)
		s.render(w, "password.html", map[string]interface{}{
			"CSRF": token, "Forced": true, "Error": "Password must be at least 8 characters",
		})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPw), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	user, err := s.store.GetAdminUserByUsername(r.Context(), principal.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	user.PasswordHash = string(hash)
	if err := s.store.UpdateAdminUser(r.Context(), user); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sessionMgr.ClearSessionCookie(w)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

// --- Dashboard ---

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	stats, _ := s.store.GetDashboardStats(r.Context())
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "dashboard.html", map[string]interface{}{
		"Stats": stats, "CSRF": token,
	})
}

// --- Agents ---

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	agents, _ := s.agentService.ListAgents(r.Context())
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "agents.html", map[string]interface{}{
		"Agents": agents, "CSRF": token, "NewKey": r.URL.Query().Get("newkey"),
	})
}

func (s *Server) handleAgentCreate(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	name := r.FormValue("name")
	desc := r.FormValue("description")
	scopes := auth.ParseScopes(r.FormValue("scopes"))
	_, rawKey, err := s.agentService.CreateAgent(r.Context(), name, desc, scopes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/agents?newkey="+rawKey, http.StatusSeeOther)
}

func (s *Server) handleAgentRotate(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	id := r.FormValue("id")
	rawKey, err := s.agentService.RotateKey(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/agents?newkey="+rawKey, http.StatusSeeOther)
}

func (s *Server) handleAgentRevoke(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	id := r.FormValue("id")
	if err := s.agentService.Revoke(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/agents", http.StatusSeeOther)
}

// --- Policies ---

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	policies := s.policyLoader.GetPolicies()
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "policies.html", map[string]interface{}{
		"Policies": policies, "CSRF": token,
	})
}

func (s *Server) handlePolicyImport(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	yamlData := r.FormValue("yaml")
	if _, err := s.policyLoader.ImportFromYAML([]byte(yamlData)); err != nil {
		http.Error(w, "Import failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/policies", http.StatusSeeOther)
}

func (s *Server) handlePolicyExport(w http.ResponseWriter, r *http.Request) {
	data, err := s.policyLoader.ExportToYAML()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/yaml")
	w.Header().Set("Content-Disposition", "attachment; filename=policies.yaml")
	w.Write(data)
}

// --- Approvals ---

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	pending, _ := s.approvals.List(r.Context(), "pending")
	decided, _ := s.approvals.List(r.Context(), "")
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "approvals.html", map[string]interface{}{
		"Pending": pending, "Decided": decided, "CSRF": token,
	})
}

func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if !auth.ValidateCSRF(r) {
		http.Error(w, "CSRF failed", http.StatusForbidden)
		return
	}
	principal := auth.PrincipalFromContext(r.Context())
	id := r.FormValue("id")
	approved := r.FormValue("decision") == "approve"
	approverID := ""
	if principal != nil {
		approverID = principal.ID
	}
	if _, err := s.approvals.Decide(r.Context(), id, approverID, approved); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/approvals", http.StatusSeeOther)
}

// --- Audit ---

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	events, total, _ := s.store.SearchAuditEvents(r.Context(), database.AuditSearchParams{
		PrincipalID:   q.Get("principal_id"),
		PrincipalType: q.Get("principal_type"),
		Decision:      q.Get("decision"),
		StartDate:     q.Get("start"),
		EndDate:       q.Get("end"),
		DetectionType: q.Get("detection"),
		Limit:         limit,
		Offset:        offset,
	})
	token := auth.EnsureCSRFToken(w, r)
	s.render(w, "audit.html", map[string]interface{}{
		"Events": events, "Total": total, "Limit": limit, "Offset": offset,
		"CSRF": token,
		"FPrincipalID": q.Get("principal_id"), "FDecision": q.Get("decision"),
		"FStart": q.Get("start"), "FEnd": q.Get("end"),
	})
}

// --- API ---

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	stats, _ := s.store.GetDashboardStats(r.Context())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

// --- Helpers ---

var decisionOptions = []string{"allow", "deny", "redact", "require_approval"}

func (s *Server) render(w http.ResponseWriter, name string, data map[string]interface{}) {
	if data == nil {
		data = map[string]interface{}{}
	}
	data["Decisions"] = decisionOptions
	if _, ok := data["Nav"]; !ok {
		data["Nav"] = true
	}
	pageName := strings.TrimSuffix(name, ".html")
	data["Page"] = pageName
	if _, ok := data["Title"]; !ok {
		data["Title"] = pageName
	}
	// Render the page content into a buffer first.
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, "page:"+pageName, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	data["Content"] = template.HTML(buf.String())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
	}
}

// checkPassword compares a bcrypt hash with a plaintext password.
func checkPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
