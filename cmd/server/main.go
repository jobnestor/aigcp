// Command server runs the aigcp AI gateway control plane.
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/bcrypt"

	"github.com/jobnestor/aigcp/internal/approval"
	"github.com/jobnestor/aigcp/internal/audit"
	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/canary"
	"github.com/jobnestor/aigcp/internal/config"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/detect"
	"github.com/jobnestor/aigcp/internal/gateway"
	"github.com/jobnestor/aigcp/internal/middleware"
	"github.com/jobnestor/aigcp/internal/policy"
	"github.com/jobnestor/aigcp/internal/web"
)

// defaultAdminPassword is the bootstrap password that triggers a forced change.
const defaultAdminPassword = "changeme"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config error", "error", err)
		os.Exit(1)
	}

	// Open database and run migrations.
	store, err := database.NewSQLiteStore(cfg.DatabaseURL)
	if err != nil {
		slog.Error("database error", "error", err)
		os.Exit(1)
	}
	defer store.Close()
	if err := database.RunMigrations(store.DB()); err != nil {
		slog.Error("migration error", "error", err)
		os.Exit(1)
	}

	// Bootstrap admin user if none exists.
	bootstrapAdmin(context.Background(), store, cfg)

	// Warn loudly if still on the default password.
	if cfg.AdminPassword == defaultAdminPassword {
		slog.Warn("admin password is the default 'changeme' - change it immediately via the admin UI")
	}

	// Build services.
	// Hash-based custom secret detector: hashes only, from SECRET_HASHES_FILE.
	var hexHashes []string
	if hf := os.Getenv("SECRET_HASHES_FILE"); hf != "" {
		if h, err := detect.LoadHashesFromFile(hf); err == nil && len(h) > 0 {
			hexHashes = h
			slog.Info("custom secret hashes loaded", "file", hf, "count", len(h))
		} else if err != nil {
			slog.Warn("could not load SECRET_HASHES_FILE", "error", err)
		}
	}
	// AI-voice banned phrases (e.g. synced from deploy_jobster voice/banned-phrases.txt).
	var bannedPhrases []string
	if vf := os.Getenv("VOICE_BANNED_FILE"); vf != "" {
		if p, err := detect.LoadPhrasesFromFile(vf); err == nil && len(p) > 0 {
			bannedPhrases = p
			slog.Info("voice banned phrases loaded", "file", vf, "count", len(p))
		} else if err != nil {
			slog.Warn("could not load VOICE_BANNED_FILE", "error", err)
		}
	}
	detector := detect.NewRegistryFull(hexHashes, bannedPhrases)
	policyLoader := policy.NewLoaderWithPack(cfg.PoliciesDir, cfg.PolicyPack, store)
	if cfg.PolicyPack != "" {
		slog.Info("loading policy pack", "pack", cfg.PolicyPack)
	}
	if err := policyLoader.Load(); err != nil {
		slog.Error("policy load error", "error", err)
		os.Exit(1)
	}
	agentService := auth.NewAgentService(store)
	sessionMgr := auth.NewSessionManager(cfg.SessionSecret, cfg.CookieSecure)
	authMW := auth.NewMiddleware(agentService, sessionMgr)
	approvalSvc := approval.NewService(store)
	auditRec := audit.NewRecorder(store)
	gw := gateway.New(cfg.UpstreamBaseURL, cfg.UpstreamAPIKey, cfg.RouteForModel, cfg.KeyForModel, detector, policyLoader, approvalSvc, auditRec, canary.NewService(store), cfg.LogMode == "full")
	webSrv, err := web.NewServer(store, agentService, sessionMgr, policyLoader, approvalSvc)
	if err != nil {
		slog.Error("web server error", "error", err)
		os.Exit(1)
	}

	// Rate limiter: per-principal, cfg.RateLimitPerMinute per minute.
	rl := middleware.NewRateLimiter(cfg.RateLimitPerMinute, time.Minute)

	// Routes.
	mux := http.NewServeMux()

	// Health check (no auth).
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	// Prometheus metrics (no auth - scrape internally).
	mux.Handle("/metrics", promhttp.Handler())

	// AGP discovery document (no auth).
	mux.HandleFunc("GET /.well-known/agp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"protocol": "agp",
			"version":  "0.1",
			"endpoints": map[string]string{
				"proxy":      "/v1/chat/completions",
				"check":      "/v1/check",
				"approvals":  "/v1/approvals/{id}",
				"health":     "/health",
				"metrics":    "/metrics",
			},
			"decisions": []string{"allow", "deny", "redact", "require_approval"},
		})
	})

	// Admin web UI.
	webSrv.RegisterRoutes(mux, authMW)

	// Gateway API (auth + rate limit required).
	// Agents send requests here; they are proxied to the upstream LLM.
	gwHandler := authMW.RequireAuth(
		rl.Middleware(func(r *http.Request) string {
			p := auth.PrincipalFromContext(r.Context())
			if p != nil {
				return p.ID
			}
			return r.RemoteAddr
		})(gw),
	)
	mux.Handle("/v1/", gwHandler)

	handler := http.Handler(mux)

	var srv *http.Server
	switch cfg.TLSMode {
	case "autocert":
		srv = startAutocert(cfg, mux)
	case "cert":
		srv = startWithCert(cfg, mux)
	default:
		srv = &http.Server{
			Addr:         cfg.ListenAddr,
			Handler:      handler,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 180 * time.Second,
			IdleTimeout:  60 * time.Second,
		}
		go func() {
			slog.Info("aigcp server starting", "addr", cfg.ListenAddr, "upstream", cfg.UpstreamBaseURL)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("server error", "error", err)
				os.Exit(1)
			}
		}()
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	slog.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
}

// startWithCert runs aigcp with TLS using the operator's own certificate files.
func startWithCert(cfg *config.Config, mux *http.ServeMux) *http.Server {
	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 180 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	go func() {
		slog.Info("aigcp server starting (TLS, custom cert)", "addr", cfg.ListenAddr, "cert", cfg.TLSCertFile)
		if err := srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()
	return srv
}

// startAutocert runs aigcp with built-in TLS via Let's Encrypt (autocert).
// It serves HTTPS on cfg.ListenAddr (use :443) and plain HTTP on cfg.HTTPAddr
// for ACME HTTP-01 challenges plus redirect to HTTPS.
func startAutocert(cfg *config.Config, mux *http.ServeMux) *http.Server {
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.TLSCacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.TLSDomain),
	}
	if cfg.TLSEmail != "" {
		m.Email = cfg.TLSEmail
	}

	// Plain HTTP: ACME HTTP-01 challenges via autocert; everything else redirects to HTTPS.
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+cfg.TLSDomain+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	httpMux := http.NewServeMux()
	httpMux.Handle("/", m.HTTPHandler(redirect))

	go func() {
		slog.Info("HTTP (ACME + redirect) listening", "addr", cfg.HTTPAddr)
		if err := http.ListenAndServe(cfg.HTTPAddr, httpMux); err != nil && err != http.ErrServerClosed {
			slog.Error("http server error", "error", err)
		}
	}()

	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 180 * time.Second,
		IdleTimeout:  60 * time.Second,
		TLSConfig:    m.TLSConfig(),
	}
	go func() {
		slog.Info("aigcp server starting (TLS autocert)", "addr", cfg.ListenAddr, "domain", cfg.TLSDomain)
		if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()
	return srv
}

// bootstrapAdmin creates the initial admin user if no admin exists yet.
func bootstrapAdmin(ctx context.Context, store database.Store, cfg *config.Config) {
	_, err := store.GetAdminUserByUsername(ctx, cfg.AdminUsername)
	if err == nil {
		return // admin already exists
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
	if err != nil {
		slog.Error("hashing admin password", "error", err)
		os.Exit(1)
	}
	user := &database.AdminUser{
		ID:           uuid.New().String(),
		Username:     cfg.AdminUsername,
		PasswordHash: string(hash),
		CreatedAt:    time.Now().UTC(),
	}
	if err := store.CreateAdminUser(ctx, user); err != nil {
		slog.Error("creating admin user", "error", err)
		os.Exit(1)
	}
	slog.Info("bootstrap admin user created", "username", cfg.AdminUsername)
}
