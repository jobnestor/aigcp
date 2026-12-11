# aigcp: AI Gateway Control Plane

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

**Working server.** Gateway proxy, admin UI, policy engine, detection, audit,
approvals, and CLI are all implemented and smoke-tested.

| Package | What it does |
|---------|--------------|
| `internal/auth` | Agent API keys (bcrypt-hashed, `aigcp_` prefix), admin sessions (HMAC-signed cookies), CSRF, scope middleware |
| `internal/detect` | Regex detectors for secrets (AWS, OpenAI, GitHub, Stripe, JWT, private keys…) and PII (email, phone, SSN, address), with redaction |
| `internal/canary` | Decoy credentials: create, store as hashes, recognise in traffic |
| `internal/policy` | YAML-driven rules with priority, conditions (field/operator/value), actions: `allow`, `deny`, `redact`, `require_approval`; unit-tested |
| `internal/database` | Pure-Go SQLite (modernc, no CGO) with migrations; interface allows Postgres later |
| `internal/gateway` | Reverse proxy with detection + policy enforcement, SSE streaming, approval replay |
| `internal/web` | Admin dashboard: login, agents CRUD, policies import/export, approvals, audit log |
| `internal/approval` | Approval workflow: create, poll, decide, replay on approval |
| `internal/audit` | Append-only audit log with trace IDs, hashes, optional full text |
| `internal/middleware` | Per-principal rate limiter |
| `cmd/server` | HTTP server wiring all services, graceful shutdown, admin bootstrap |
| `cmd/cli` | Manage agents, policies, admin users from the CLI |

### Gateway endpoints (AGP v0.1, see `PROTOCOL.md`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/.well-known/agp` | Protocol discovery document |
| `POST` | `/v1/chat/completions` | Proxied to upstream after policy check |
| `POST` | `/v1/check` | Pre-flight policy evaluation (no forwarding) |
| `GET` | `/v1/approvals/{id}` | Poll approval; replays upstream when approved |
| `GET` | `/health` | Health check (no auth) |
| `GET` | `/metrics` | Prometheus metrics (no auth) |
| `GET/POST` | `/admin/*` | Admin web UI (incl. `/admin/onboarding` getting-started wizard) |

## Blocking specific sensitive values (hash-based)

To block an exact value (a codename, an internal token) without writing it into
a rule, store only its SHA-256 hash:

```bash
echo "acme-internal-codename" | ./bin/cli.exe secret hash   # prints hash; value never stored
./bin/cli.exe secret add <hash>                             # appends to policies/secret-hashes.txt (gitignored)
SECRET_HASHES_FILE=policies/secret-hashes.txt ./bin/server  # loads hashes at startup
```

The detector hashes every token, line, and word n-gram (up to 6 words) in the
text and matches against the hash set. Packs include a `no-custom-secrets` rule
(`detection.name == custom_secret` -> deny). The plaintext never appears in any
policy, config, or log.

## Canaries: catch an agent reading what it shouldn't

Plant a decoy AWS key somewhere an agent has no reason to look. If the key ever
passes through the gateway, the request is blocked whatever the policy says:

```bash
./bin/cli.exe canary create my-agent "repo/.env.backup" >> repo/.env.backup
./bin/cli.exe canary list
```

A hit names the agent and the place it was planted in the audit log
(`canary:my-agent@repo/.env.backup`), logs `CANARY TRIPPED` at error level and
increments `aigcp_canary_hits_total`, so alert on any increase. The agent only
sees an ordinary policy denial. (`/metrics` has no auth, so keep it
unreachable for agents.) Only hashes are stored, and new canaries work
without a restart.

Limits: the key belongs to no AWS account, so using it directly against AWS
raises no alarm here. Encoded values (e.g. base64) are not recognised.

## Streaming

Streamed responses are scanned before they reach the agent, so the last 256
characters are held back until the text after them is known. A response that is
denied gets a 403 if nothing was sent yet, otherwise the stream ends with a
`policy_denied` error event instead of `[DONE]`. Streams that interleave several
answers (`n` > 1) are held until complete.

## AI-voice enforcement on model output

Point the gateway at a banned-phrases list (e.g. deploy_jobster's
`voice/banned-phrases.txt`) and every LLM response passing through is scanned:

```bash
./bin/cli.exe voice sync            # copies deploy_jobster's list into policies/banned-phrases.txt
VOICE_BANNED_FILE=policies/banned-phrases.txt ./bin/server
```

Detected phrases are redacted in the response (see the detection name in the audit log)
or denied, depending on the pack's `clean-ai-voice` rule. Requests are scanned
too, so a prompt full of slop gets flagged on the way in as well.

## Policy packs: set it and forget it

Pre-built packs in `policies/packs/`: `balanced` (default), `strict`,
`permissive`, `gdpr`, `hipaa`, `finance`.

```bash
POLICY_PACK=strict ./bin/server        # load a pack at startup
aigcp pack list                        # list packs
aigcp pack apply gdpr                  # import a pack into the DB
```

## Onboarding

First login lands on **Getting started** (`/admin/onboarding`): a live
checklist that walks through securing the admin account, picking a pack,
creating an agent, sending a test request, and viewing the audit log.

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
| `UPSTREAM_API_KEY` | (none) | API key for upstream provider |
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
- **Audit**: append-only `audit_events` table: trace ID, principal, decision, detections, policy trace, hashes (or full text in `full` mode)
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
