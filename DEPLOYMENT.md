# Deploying aigcp with TLS

## Choosing a TLS option

| Option | When | Setup |
|--------|------|-------|
| `TLS_MODE=autocert` | public domain, ports 80/443 open | `TLS_DOMAIN=...`, nothing else |
| `TLS_MODE=cert` | you already have a cert (CA, Cloudflare, wildcard) | `TLS_CERT_FILE` + `TLS_KEY_FILE` |
| reverse proxy (Caddy/nginx) | LAN, Docker internal, behind Cloudflare | proxy terminates TLS, `COOKIE_SECURE=true` |
| no TLS | localhost only | default |



aigcp itself speaks plain HTTP. In production, put it behind a reverse proxy
that terminates TLS (Caddy, nginx, or Cloudflare Tunnel). Never expose it
directly on the internet.

## Option 0: built-in TLS (autocert, no proxy needed)

aigcp can terminate TLS itself with Let's Encrypt. Requires a public domain
and ports 80 + 443 open.

```bash
TLS_MODE=autocert TLS_DOMAIN=ai-gateway.example.com TLS_EMAIL=admin@example.com TLS_CACHE_DIR=/data/certs LISTEN_ADDR=:443 HTTP_ADDR=:80 ./bin/server
```

- `:443` serves HTTPS with an auto-renewed cert (cached in `TLS_CACHE_DIR`, persist it).
- `:80` answers ACME HTTP-01 challenges and redirects everything else to HTTPS.
- `COOKIE_SECURE` is forced on. Config is validated at startup (missing `TLS_DOMAIN` fails fast).

## Option 0b: your own certificate

aigcp can serve TLS directly with a certificate you already have (e.g. from
your CA, Cloudflare Origin cert, or a wildcard cert):

```bash
TLS_MODE=cert TLS_CERT_FILE=/etc/aigcp/fullchain.pem TLS_KEY_FILE=/etc/aigcp/privkey.pem LISTEN_ADDR=:443 ./bin/server
```

The cert/key pair is validated at startup (bad pair fails fast).
`COOKIE_SECURE` is forced on. Self-signed certs work for internal deployments.

## Option 1: reverse proxy (Caddy, simplest when aigcp runs on a LAN/private host)



```caddyfile
ai-gateway.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy auto-provisions Let's Encrypt certificates.

## Option 2: nginx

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

## Docker with built-in TLS

```bash
docker run -d --name aigcp \
  -p 80:80 -p 443:443 \
  -v aigcp-data:/data \
  -e DATABASE_URL=/data/aigcp.db \
  -e TLS_MODE=autocert \
  -e TLS_DOMAIN=ai-gateway.example.com \
  -e TLS_EMAIL=admin@example.com \
  -e TLS_CACHE_DIR=/data/certs \
  -e LISTEN_ADDR=:443 -e HTTP_ADDR=:80 \
  -e ADMIN_PASSWORD=<strong> \
  -e UPSTREAM_API_KEY=<key> \
  -e POLICY_PACK=balanced \
  aigcp:latest
```

`/data` holds both the SQLite DB and the ACME cert cache. Ports 80 and 443
must be public for Let's Encrypt HTTP-01 validation.
