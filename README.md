# aigcp — AI Gateway Control Plane

A self-hosted proxy that sits between AI agents and LLM providers (OpenAI, etc.),
inspecting and controlling every request: detecting secrets and PII, enforcing
YAML-driven policies, requiring human approval for risky actions, and keeping a
full audit trail.

```
AI Agent ──► aigcp ──► LLM Provider (OpenAI / Anthropic / local)
               │
               ├─ auth: agent API keys + admin sessions
               ├─ detect: secrets + PII scanning and redaction
               ├─ policy: YAML rules → allow / deny / redact / require_approval
               ├─ approval: human-in-the-loop queue
               └─ audit: append-only log of every request
```

## Status

**Foundation built, server not yet wired.** The core packages are implemented
(auth, detection, policy engine, database layer, config) but the HTTP server
entry point (`cmd/server`), CLI (`cmd/cli`), gateway proxy, and web admin UI
are still empty scaffolds.

| Package | Status | What it does |
|---------|--------|--------------|
| `internal/auth` | ✅ done | Agent API keys (bcrypt-hashed, `aigcp_` prefix), admin sessions (HMAC-signed cookies), CSRF, scope middleware |
| `internal/detect` | ✅ done | Regex detectors for secrets (AWS, OpenAI, GitHub, Stripe, JWT, private keys…) and PII (email, phone, SSN, address), with redaction |
| `internal/policy` | ✅ done | YAML-driven rules with priority, conditions (field/operator/value), actions: `allow`, `deny`, `redact`, `require_approval` |
| `internal/database` | ✅ done | SQLite store with migrations (agents, admin_users, policies, approval_requests, audit_events); interface allows Postgres later |
| `internal/config` | ✅ done | Env-var config with defaults, validation, auto-generated session secret |
| `cmd/server` | ❌ empty | HTTP server entry point |
| `cmd/cli` | ❌ empty | CLI for managing agents/policies |
| `internal/gateway` | ❌ empty | Upstream proxy (chat completions, tool execution) |
| `internal/web` | ❌ empty | Admin dashboard (templates + static assets) |
| `internal/approval` | ❌ empty | Approval workflow logic |
| `internal/audit` | ❌ empty | Audit event helpers (store interface exists) |

## Quick start

```bash
# Configure
cp .env.example .env   # edit UPSTREAM_API_KEY, ADMIN_PASSWORD, etc.

# Build & run
make build
make run               # or: make docker && docker run -p 8080:8080 aigcp
```

## Configuration

All via environment variables (see `.env.example`):

| Var | Default | Description |
|-----|---------|-------------|
| `LISTEN_ADDR` | `:8080` | Server listen address |
| `DATABASE_URL` | `aigcp.db` | SQLite database path |
| `UPSTREAM_BASE_URL` | `https://api.openai.com` | LLM provider base URL |
| `UPSTREAM_API_KEY` | — | API key for upstream provider |
| `LOG_MODE` | `metadata` | `metadata` (hash only) or `full` (store prompts) |
| `ADMIN_USERNAME` | `admin` | Bootstrap admin username |
| `ADMIN_PASSWORD` | `changeme` | Bootstrap admin password |
| `SESSION_SECRET` | auto-generated | HMAC key for session cookies |
| `POLICIES_DIR` | `policies` | Directory of YAML policy files |

## Policy format

Policies are YAML files in `POLICIES_DIR` (or managed via DB). Lower `priority`
= evaluated first. Example:

```yaml
id: block-secrets
name: Block requests containing secrets
priority: 10
rules:
  - id: no-secrets
    conditions:
      - field: detection.type
        operator: eq
        value: secret
    action: deny
  - id: redact-pii
    conditions:
      - field: detection.type
        operator: eq
        value: pii
    action: redact
```

### Condition fields

`principal.type`, `principal.id`, `model`, `provider`, `tool_action`,
`detection.type`, `content`

### Operators

`eq`, `neq`, `in`, `not_in`, `contains`, `exists`

### Actions

| Action | Effect |
|--------|--------|
| `allow` | Pass through |
| `deny` | Reject with 403 |
| `redact` | Replace detected values with `[REDACTED:name]` |
| `require_approval` | Queue for admin approval before forwarding |

## Architecture

- **Go 1.22**, SQLite via `database/sql` (store interface allows swapping to Postgres)
- **Auth**: Bearer tokens for agents (`aigcp_...`), signed cookies for admin users, CSRF on mutations
- **Detection**: pluggable regex detectors, runs on request and response content
- **Policy**: deterministic evaluation, no LLM involved; full trace of applied rules
- **Audit**: append-only `audit_events` table — trace ID, principal, decision, detections, policy trace, hashes (or full text in `full` mode)
- **Docker**: multi-stage build, `debian:bookworm-slim`, single `server` binary

## Development

```bash
make build    # build server + cli binaries
make test     # go test -race
make lint     # golangci-lint
make fmt      # gofmt + go mod tidy
make run      # build + run with .env
make docker   # build Docker image
```
