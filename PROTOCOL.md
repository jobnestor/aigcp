# AGP — Agent Gateway Protocol, v0.1

A minimal, open protocol for AI agents to talk to a policy-enforcing gateway.
Complements MCP (tool access) and ACP (editor/agent UX): AGP is the **wire
protocol between an agent and its gateway** — auth, pre-flight policy checks,
traced proxying, and human-approval polling.

## Design principles

1. **HTTP/JSON + SSE.** No custom framing. Works through any proxy.
2. **Bearer agent keys.** `Authorization: Bearer aigcp_<hex>`.
3. **Every request is traced.** Responses carry `X-Aigcp-Trace`.
4. **Decisions are explicit.** `X-Aigcp-Decision: allow|deny|redact|require_approval`.
5. **Pre-flight is free.** `POST /v1/check` evaluates policy without forwarding.
6. **Errors are structured.** JSON with `error`, `trace`, and `rules` when denied.

## Discovery

```
GET /.well-known/agp
```

```json
{
  "protocol": "agp",
  "version": "0.1",
  "endpoints": {
    "proxy": "/v1/chat/completions",
    "check": "/v1/check",
    "approvals": "/v1/approvals/{id}",
    "health": "/health",
    "metrics": "/metrics"
  },
  "decisions": ["allow", "deny", "redact", "require_approval"]
}
```

## Endpoints

### `POST /v1/chat/completions` — proxied request

Standard OpenAI-compatible body. The gateway scans content, evaluates
policies, then:

| Decision | Status | Body |
|----------|--------|------|
| `allow` | upstream status | upstream response (JSON or SSE stream) |
| `deny` | 403 | `{"error","trace","rules"}` |
| `redact` | upstream status | forwarded with `[REDACTED:*]` substitutions |
| `require_approval` | 202 | `{"error":"request requires approval","approval_id","trace"}` |

### `POST /v1/check` — pre-flight policy check (no forwarding)

Same body as proxy. Returns what *would* happen:

```json
{
  "decision": "deny",
  "trace": "9e96ee35-...",
  "detections": ["secret:aws_access_key(1)"],
  "rules": [{"rule_id":"no-secrets-in-prompt","policy_id":"block-secrets","decision":"deny"}]
}
```

Status codes: 200 = allow/redact (see `decision`), 403 = deny, 202 = require_approval.

### `GET /v1/approvals/{id}` — poll approval; replay on approval

- 202 `{"status":"pending"}` while waiting
- 403 `{"status":"denied"}` if denied
- On approval: the original request is replayed upstream and the real
  response is returned (200 + upstream body, or SSE stream)

### `GET /health` — `{"status":"ok"}` (no auth)
### `GET /metrics` — Prometheus text format (no auth; scrape internally)

## Headers

| Header | Direction | Meaning |
|--------|-----------|---------|
| `Authorization: Bearer aigcp_...` | request | agent credential |
| `X-Aigcp-Trace` | response | audit trace ID |
| `X-Aigcp-Decision` | response | policy decision for this request |

## Error format

```json
{
  "error": "request denied by policy",
  "trace": "9e96ee35-4079-4592-8a91-94b14664233a",
  "rules": [{"rule_id": "...", "policy_id": "...", "decision": "deny"}]
}
```

## Agent integration example

```python
import requests

GW = "http://127.0.0.1:8080"
KEY = "aigcp_..."
H = {"Authorization": f"Bearer {KEY}"}

# 1. Pre-flight: would this be allowed?
r = requests.post(f"{GW}/v1/check", headers=H, json={
    "model": "gpt-4o",
    "messages": [{"role": "user", "content": user_input}],
})
if r.status_code == 403:
    raise Exception(f"blocked by policy: {r.json()}")

# 2. Real request
r = requests.post(f"{GW}/v1/chat/completions", headers=H, json={
    "model": "gpt-4o",
    "messages": [{"role": "user", "content": user_input}],
    "stream": True,
})
if r.status_code == 202:
    approval_id = r.json()["approval_id"]
    # poll until approved, then response is replayed
    while True:
        p = requests.get(f"{GW}/v1/approvals/{approval_id}", headers=H)
        if p.status_code != 202:
            break
print(r.headers.get("X-Aigcp-Trace"), r.headers.get("X-Aigcp-Decision"))
```

## Relationship to MCP / ACP

| Protocol | Layer | Question it answers |
|----------|-------|---------------------|
| **MCP** | tool access | "What can the agent do?" |
| **ACP** | editor UX | "How does the user drive the agent?" |
| **AGP** | gateway | "Is this request safe/allowed, and who approved it?" |

AGP is deliberately boring: no new transport, no new crypto, just a contract
for enforcement points between agents and models.
