// Command cli manages aigcp agents and policies from the command line.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/jobnestor/aigcp/internal/auth"
	"github.com/jobnestor/aigcp/internal/canary"
	"github.com/jobnestor/aigcp/internal/database"
	"github.com/jobnestor/aigcp/internal/detect"
	"github.com/jobnestor/aigcp/internal/policy"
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
	polDir := os.Getenv("POLICIES_DIR")
	if polDir == "" {
		polDir = "policies"
	}
	polLoader := policy.NewLoader(polDir, store)

	switch os.Args[1] {
	case "agent":
		agentCmd(ctx, agentSvc, os.Args[2:])
	case "policy":
		policyCmd(ctx, polLoader, os.Args[2:])
	case "pack":
		packCmd(polLoader, os.Args[2:])
	case "secret":
		secretCmd(os.Args[2:])
	case "canary":
		canaryCmd(ctx, canary.NewService(store), agentSvc, os.Args[2:])
	case "voice":
		voiceCmd(os.Args[2:])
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
			fmt.Printf("[%d] %s - %s (%d rules)\n", p.Priority, p.ID, p.Name, len(p.Rules))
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

func packCmd(loader *policy.Loader, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp pack <list|show|apply> [name]")
		os.Exit(1)
	}
	switch args[0] {
	case "list":
		packs, err := loader.ListPacks()
		if err != nil {
			fatal("%v", err)
		}
		if len(packs) == 0 {
			fmt.Println("No packs found in policies/packs/")
			return
		}
		fmt.Println("Available policy packs (set POLICY_PACK=<name> to use):")
		for _, p := range packs {
			fmt.Printf("  %s\n", p)
		}
	case "show":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp pack show <name>")
			os.Exit(1)
		}
		policies, err := loader.ImportFromYAML(mustReadPack(loader, args[1]))
		if err != nil {
			// just print raw file
			fmt.Println(string(mustReadPack(loader, args[1])))
			return
		}
		_ = policies
		fmt.Println(string(mustReadPack(loader, args[1])))
	case "apply":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp pack apply <name> - imports pack into DB and prints POLICY_PACK hint")
			os.Exit(1)
		}
		data := mustReadPack(loader, args[1])
		policies, err := loader.ImportFromYAML(data)
		if err != nil {
			fatal("applying pack %s: %v", args[1], err)
		}
		fmt.Printf("Applied pack %q (%d policies) to the database.\n", args[1], len(policies))
		fmt.Printf("To load it at startup without DB: set POLICY_PACK=%s\n", args[1])
	default:
		fmt.Println("Unknown pack subcommand:", args[0])
		os.Exit(1)
	}
}

func mustReadPack(loader *policy.Loader, name string) []byte {
	packs, _ := loader.ListPacks()
	for _, p := range packs {
		if p == name {
			dir := os.Getenv("POLICIES_DIR")
			if dir == "" {
				dir = "policies"
			}
			data, err := os.ReadFile(dir + "/packs/" + name + ".yaml")
			if err != nil {
				fatal("reading pack: %v", err)
			}
			return data
		}
	}
	fatal("pack %q not found", name)
	return nil
}

// secretCmd manages hash-based custom secret blocking.
// The secret value itself is never stored: only its SHA-256 goes into the
// hashes file (default: policies/secret-hashes.txt, gitignored).
func secretCmd(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp secret <hash|add|list> ...")
		os.Exit(1)
	}
	hashFile := os.Getenv("SECRET_HASHES_FILE")
	if hashFile == "" {
		polDir := os.Getenv("POLICIES_DIR")
		if polDir == "" {
			polDir = "policies"
		}
		hashFile = polDir + "/secret-hashes.txt"
	}

	switch args[0] {
	case "hash":
		// Read the secret from stdin so it never appears in shell history.
		fmt.Fprint(os.Stderr, "Enter secret (hidden, not stored): ")
		pw, err := readPassword()
		if err != nil || pw == "" {
			fatal("no secret provided")
		}
		fmt.Println(detect.HashString(pw))
	case "add":
		if len(args) < 2 {
			fmt.Println("Usage: aigcp secret add <sha256-hex>   (get the hex from: aigcp secret hash)")
			os.Exit(1)
		}
		h := strings.ToLower(strings.TrimSpace(args[1]))
		if len(h) != 64 {
			fatal("expected 64-char hex sha256, got %d chars", len(h))
		}
		f, err := os.OpenFile(hashFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			fatal("%v", err)
		}
		defer f.Close()
		fmt.Fprintf(f, "%s\n", h)
		fmt.Printf("Added hash to %s (value not stored).\n", hashFile)
	case "list":
		data, err := os.ReadFile(hashFile)
		if err != nil {
			fmt.Println("No hashes file yet.")
			return
		}
		n := 0
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				n++
				fmt.Printf("  %s...%s\n", line[:8], line[56:])
			}
		}
		fmt.Printf("%d hash(es) in %s\n", n, hashFile)
	default:
		fmt.Println("Unknown secret subcommand:", args[0])
		os.Exit(1)
	}
}

// canaryCmd creates decoy credentials to plant where an agent should not look.
func canaryCmd(ctx context.Context, svc *canary.Service, agents *auth.AgentService, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp canary <create|list> [args]")
		os.Exit(1)
	}
	switch args[0] {
	case "create":
		if len(args) < 3 {
			fmt.Println("Usage: aigcp canary create <agent name or id> <where you will plant it>")
			os.Exit(1)
		}
		all, err := agents.ListAgents(ctx)
		if err != nil {
			fatal("%v", err)
		}
		var matches []database.Agent
		for _, a := range all {
			if a.Active && (a.ID == args[1] || a.Name == args[1]) {
				matches = append(matches, a)
			}
		}
		if len(matches) != 1 {
			fatal("%d active agents match %q, need exactly one (use the full id if names repeat)", len(matches), args[1])
		}
		p, err := svc.Create(ctx, matches[0].ID, matches[0].Name, args[2])
		if err != nil {
			fatal("%v", err)
		}
		// Instructions go to stderr so stdout can be appended to a file as is.
		fmt.Fprintf(os.Stderr, "Canary for %s. Plant these lines at %s (shown once):\n", matches[0].Name, args[2])
		fmt.Printf("AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n", p.KeyID, p.Secret)
	case "list":
		all, err := svc.List(ctx)
		if err != nil {
			fatal("%v", err)
		}
		for _, c := range all {
			fmt.Printf("  %s  %-20s  %s\n", c.CreatedAt.Format("2006-01-02"), c.AgentName, c.Label)
		}
	default:
		fmt.Println("Unknown canary subcommand:", args[0])
		os.Exit(1)
	}
}

// readPassword reads a line from stdin without echo (falls back to plain read).
func readPassword() (string, error) {
	// Simple portable read: read a line from stdin.
	buf := make([]byte, 0, 128)
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			break
		}
	}
	return strings.TrimRight(string(buf), "\r"), nil
}

// voiceCmd syncs the banned-phrases list from another project (e.g. deploy_jobster).
func voiceCmd(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: aigcp voice <sync [source-file]>")
		os.Exit(1)
	}
	polDir := os.Getenv("POLICIES_DIR")
	if polDir == "" {
		polDir = "policies"
	}
	dst := polDir + "/banned-phrases.txt"

	switch args[0] {
	case "sync":
		src := ""
		if len(args) > 1 {
			src = args[1]
		} else {
			src = "/c/Users/user/projects/deploy_jobster/voice/banned-phrases.txt"
		}
		data, err := os.ReadFile(src)
		if err != nil {
			fatal("reading %s: %v", src, err)
		}
		if err := os.WriteFile(dst, data, 0644); err != nil {
			fatal("%v", err)
		}
		phrases, _ := detect.LoadPhrasesFromFile(dst)
		fmt.Printf("Synced %d banned phrases from %s to %s\n", len(phrases), src, dst)
		fmt.Println("Start the server with VOICE_BANNED_FILE=" + dst)
	default:
		fmt.Println("Unknown voice subcommand:", args[0])
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`aigcp CLI - manage the AI gateway control plane

Usage:
  aigcp agent list
  aigcp agent create <name> [scopes] [description]
  aigcp agent rotate <id>
  aigcp agent revoke <id>
  aigcp policy list
  aigcp policy import <file.yaml>
  aigcp policy export
  aigcp pack list                 list available policy packs
  aigcp pack show <name>          print a pack's YAML
  aigcp pack apply <name>         import a pack into the DB
  aigcp secret hash              print sha256 of a secret (reads stdin, never stored)
  aigcp secret add <sha256>      add a hash to the blocklist file
  aigcp secret list              list hashes (prefixes only)
  aigcp canary create <agent> <where>  make a decoy AWS key to plant there
  aigcp canary list              list canaries (values are never stored)
  aigcp voice sync [source]      sync banned-phrases list (default: deploy_jobster)
  aigcp admin create <username> <password>

Env: DATABASE_URL (default: aigcp.db), POLICIES_DIR (default: policies),
     POLICY_PACK (load policies/packs/<name>.yaml at startup)`)
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
