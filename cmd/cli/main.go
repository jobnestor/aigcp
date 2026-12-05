// Command cli manages aigcp agents and policies from the command line.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/yourorg/aigcp/internal/auth"
	"github.com/yourorg/aigcp/internal/database"
	"github.com/yourorg/aigcp/internal/policy"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	dbPath := os.Getenv("DATABASE_URL")
	if dbPath == "" {
		dbPath = "aigcp.db"
	}

	store, err := database.NewSQLiteStore(dbPath)
	if err != nil {
		fatal("opening database: %v", err)
	}
	defer store.Close()
	if err := database.RunMigrations(store.DB()); err != nil {
		fatal("migrations: %v", err)
	}

	ctx := context.Background()
	agentSvc := auth.NewAgentService(store)
	polLoader := policy.NewLoader(os.Getenv("POLICIES_DIR"), store)

	switch os.Args[1] {
	case "agent":
		agentCmd(ctx, agentSvc, os.Args[2:])
	case "policy":
		policyCmd(ctx, polLoader, os.Args[2:])
	case "admin":
		adminCmd(ctx, store, os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func agentCmd(ctx context.Context, svc *auth.AgentService, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp agent <list|create|rotate|revoke> [args]")
		os.Exit(1)
	}
	switch args[0] {
	case "list":
		agents, err := svc.ListAgents(ctx)
		if err != nil {
			fatal("%v", err)
		}
		for _, a := range agents {
			status := "active"
			if !a.Active {
				status = "revoked"
			}
			fmt.Printf("  %s  %-20s  %s  %s\n", a.ID[:8], a.Name, a.KeyPrefix+"…", status)
		}
	case "create":
		if len(args) < 3 {
			fmt.Println("Usage: aigcp agent create <name> [scopes] [description]")
			os.Exit(1)
		}
		name := args[1]
		scopes := auth.ParseScopes(args[2])
		desc := ""
		if len(args) > 3 {
			desc = args[3]
		}
		agent, rawKey, err := svc.CreateAgent(ctx, name, desc, scopes)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("Created agent %s (id: %s)\nAPI key (shown once): %s\n", agent.Name, agent.ID, rawKey)
	case "rotate":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp agent rotate <id>")
			os.Exit(1)
		}
		key, err := svc.RotateKey(ctx, args[1])
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("New API key (shown once): %s\n", key)
	case "revoke":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp agent revoke <id>")
			os.Exit(1)
		}
		if err := svc.Revoke(ctx, args[1]); err != nil {
			fatal("%v", err)
		}
		fmt.Println("Agent revoked.")
	default:
		fmt.Println("Unknown agent subcommand:", args[0])
		os.Exit(1)
	}
}

func policyCmd(ctx context.Context, loader *policy.Loader, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp policy <list|import|export> [args]")
		os.Exit(1)
	}
	switch args[0] {
	case "list":
		if err := loader.Load(); err != nil {
			fatal("%v", err)
		}
		for _, p := range loader.GetPolicies() {
			fmt.Printf("[%d] %s — %s (%d rules)\n", p.Priority, p.ID, p.Name, len(p.Rules))
		}
	case "import":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp policy import <file.yaml>")
			os.Exit(1)
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			fatal("%v", err)
		}
		policies, err := loader.ImportFromYAML(data)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("Imported %d policies.\n", len(policies))
	case "export":
		if err := loader.Load(); err != nil {
			fatal("%v", err)
		}
		data, err := loader.ExportToYAML()
		if err != nil {
			fatal("%v", err)
		}
		fmt.Println(string(data))
	default:
		fmt.Println("Unknown policy subcommand:", args[0])
		os.Exit(1)
	}
}

func adminCmd(ctx context.Context, store database.Store, args []string) {
	if len(args) < 2 {
		fmt.Println("Usage: aigcp admin create <username> <password>")
		os.Exit(1)
	}
	switch args[0] {
	case "create":
		if len(args) < 4 {
			fmt.Println("Usage: aigcp admin create <username> <password>")
			os.Exit(1)
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(args[2]), bcrypt.DefaultCost)
		if err != nil {
			fatal("%v", err)
		}
		user := &database.AdminUser{
			ID:           uuid.New().String(),
			Username:     args[1],
			PasswordHash: string(hash),
			CreatedAt:    time.Now().UTC(),
		}
		if err := store.CreateAdminUser(ctx, user); err != nil {
			fatal("%v", err)
		}
		fmt.Printf("Admin user %q created.\n", args[1])
	default:
		fmt.Println("Unknown admin subcommand:", args[0])
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`aigcp CLI — manage the AI gateway control plane

Usage:
  aigcp agent list
  aigcp agent create <name> [scopes] [description]
  aigcp agent rotate <id>
  aigcp agent revoke <id>
  aigcp policy list
  aigcp policy import <file.yaml>
  aigcp policy export
  aigcp admin create <username> <password>

Env: DATABASE_URL (default: aigcp.db), POLICIES_DIR (default: policies)`)
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
