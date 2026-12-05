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
```

A request with `"model": "claude-3-5-sonnet"` goes to Anthropic; `"gpt-4o"`
goes to OpenAI. Anything unmatched falls back to `UPSTREAM_BASE_URL`.
Each upstream uses the same `UPSTREAM_API_KEY` — for different keys per
provider, run one aigcp instance per provider or extend the config.
