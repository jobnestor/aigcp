# Deploying aigcp behind HTTPS

aigcp itself speaks plain HTTP. In production, put it behind a reverse proxy
that terminates TLS (Caddy, nginx, or Cloudflare Tunnel). Never expose it
directly on the internet.

## Caddy (simplest)

```caddyfile
ai-gateway.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy auto-provisions Let's Encrypt certificates.

## nginx

```nginx
server {
    listen 443 ssl;
    server_name ai-gateway.example.com;
    ssl_certificate     /etc/letsencrypt/live/ai-gateway.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ai-gateway.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 180s;   # SSE streams need a long read timeout
        proxy_buffering off;       # required for SSE streaming
    }
}
```

## Server config

```bash
LISTEN_ADDR=127.0.0.1:8080          # only the proxy can reach it
COOKIE_SECURE=true                  # mark session cookies Secure
DATABASE_URL=/data/aigcp.db
ADMIN_PASSWORD=<strong password>    # change from default immediately
UPSTREAM_API_KEY=<your LLM key>
UPSTREAM_ROUTES="claude=https://api.anthropic.com,gpt=https://api.openai.com"
POLICIES_DIR=/etc/aigcp/policies
LOG_MODE=metadata                   # or "full" to store prompt text
```

## Docker

```bash
docker run -d \
  -p 127.0.0.1:8080:8080 \
  -v aigcp-data:/data \
  -e COOKIE_SECURE=true \
  -e ADMIN_PASSWORD=<strong> \
  -e UPSTREAM_API_KEY=<key> \
  -e DATABASE_URL=/data/aigcp.db \
  aigcp:latest
```

## Multi-upstream routing

`UPSTREAM_ROUTES` maps model-name prefixes to providers (longest prefix wins):

```bash
UPSTREAM_ROUTES="claude=https://api.anthropic.com,gpt=https://api.openai.com,mistral=https://api.mistral.ai"
UPSTREAM_KEYS="claude=sk-ant-...,gpt=sk-...,mistral=..."
```

A request with `"model": "claude-3-5-sonnet"` goes to Anthropic with the
`claude` key; `"gpt-4o"` goes to OpenAI with the `gpt` key. Anything
unmatched falls back to `UPSTREAM_BASE_URL` + `UPSTREAM_API_KEY`.
Longest prefix wins, so `gpt-4o` can have its own route distinct from `gpt`.
