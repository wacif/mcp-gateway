# MCP OAuth Gateway Project (Python)

This workspace is now MCP-first and gateway-first.

- `mcp-gateway/gateway.py`: OAuth 2.1 style resource gateway with pluggable auth modes (`self`, `introspection`, `jwks`) + authenticated MCP proxy.
- `mcp-server/server.py`: demo MCP tool server (FastMCP, streamable HTTP).
- `chat-interface.html`: optional local UI; backend source of truth is the gateway endpoints.

## What this gateway implements

- RFC 9728-style protected resource metadata at `/.well-known/oauth-protected-resource`
- RFC 8414-style authorization server metadata at `/.well-known/oauth-authorization-server`
- Dynamic Client Registration (`/oauth/register`)
- Client Credentials token issuance (`/oauth/token`)
- Token revocation (`/oauth/revoke`)
- Token introspection (`/oauth/introspect`)
- Authenticated proxy to MCP upstream on `/mcp` (GET/POST/DELETE)
- `WWW-Authenticate` bearer challenge with `resource_metadata` when token is missing/invalid
- External authorization-server integration via endpoint proxying and token validation

## Project structure

```text
chat-interface.html
README.md
mcp-gateway/
  gateway.py
  requirements.txt
mcp-server/
  server.py
  requirements.txt
start-gateway.sh
.env.example
```

## Configuration

Copy env template:

```bash
cp .env.example .env
```

Key variables:

- `BASE_URL`: gateway base URL (default `http://localhost:3000`)
- `MCP_RESOURCE_PATH`: protected MCP path (default `/mcp`)
- `MCP_RESOURCE_URL`: full resource URL (default `http://localhost:3000/mcp`)
- `UPSTREAM_MCP_URL`: actual MCP server to proxy to (default `http://127.0.0.1:8000/mcp`)
- `MCP_REQUIRED_SCOPE`: scope required for `/mcp` access (default `mcp:tools`)
- `GATEWAY_SIGNING_SECRET`: JWT signing key (change in non-dev setups)
- `TOKEN_TTL_SECONDS`: token lifetime
- `ENABLE_DYNAMIC_CLIENT_REGISTRATION`: allow DCR (`true`/`false`)
- `AUTH_MODE`: `self`, `introspection`, or `jwks`
- `AUTH_ISSUER_URL`: external issuer URL in non-`self` modes
- `AUTH_*_ENDPOINT`: optional explicit auth endpoints (auto-derived for Keycloak-style issuer)
- `AUTH_JWKS_URL`: JWKS URL for `jwks` mode
- `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET`: gateway credentials for introspection mode

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r mcp-gateway/requirements.txt
pip install -r mcp-server/requirements.txt
```

Start demo MCP server:

```bash
source .venv/bin/activate
python mcp-server/server.py
```

Start gateway:

```bash
./start-gateway.sh
```

## Test with MCP Inspector

Run Inspector against the local Python MCP server:

```bash
npx -y @modelcontextprotocol/inspector .venv/bin/python mcp-server/server.py
```

Inspector will print a URL like:

```text
http://localhost:6274/?MCP_PROXY_AUTH_TOKEN=...
```

Open that URL to inspect tools, invoke them, and view notifications.

## Quick endpoint checks

### 1) Protected Resource Metadata

```bash
curl -s http://localhost:3000/.well-known/oauth-protected-resource | jq
```

### 2) Auth server metadata

```bash
curl -s http://localhost:3000/.well-known/oauth-authorization-server | jq
```

### 3) Register client

```bash
curl -s -X POST http://localhost:3000/oauth/register \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"mcp-test-client","grant_types":["client_credentials"],"scope":"mcp:tools"}' | jq
```

### 4) Issue token

```bash
curl -s -X POST http://localhost:3000/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=<CLIENT_ID>&client_secret=<CLIENT_SECRET>&scope=mcp:tools' | jq
```

### 5) Initialize MCP session through gateway

```bash
curl -i -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-05","capabilities":{},"clientInfo":{"name":"curl-client","version":"1.0.0"}}}'
```

Take `Mcp-Session-Id` from response headers.

### 6) List tools through gateway

```bash
curl -s -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Mcp-Session-Id: <SESSION_ID>" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | jq
```

  ## Your intended workflow (no Docker)

  1. **Test MCP locally**
    - Use MCP Inspector against `mcp-server/server.py`
    - Verify `tools/list` and `tools/call`

  2. **Secure MCP access**
    - Gateway enforces bearer tokens on `/mcp`
    - Only clients that can get valid tokens can use MCP

  3. **Connect MCP with Responses API**
    - Call `POST /llm/responses` on gateway
    - Gateway forwards to OpenAI Responses API and attaches MCP server config

  4. **Pass only allowed tools to LLM**
    - Send `allowed_tools` array to `/llm/responses`
    - Gateway forwards only those tools in MCP config

  ### Example: Responses call with allowed tools

  ```bash
  curl -s -X POST http://localhost:3000/llm/responses \
    -H "Authorization: Bearer <ACCESS_TOKEN>" \
    -H 'Content-Type: application/json' \
    -d '{
     "model": "gpt-5",
     "input": [{"role":"user","content":"check lahore weather"}],
     "allowed_tools": ["get_weather"]
    }' | jq
  ```

## External IdP modes (Keycloak-ready)

### Mode A: Token introspection

Set in `.env`:

```env
AUTH_MODE=introspection
AUTH_ISSUER_URL=http://localhost:8080/realms/master
OAUTH_CLIENT_ID=<gateway-client-id>
OAUTH_CLIENT_SECRET=<gateway-client-secret>
```

In this mode, `/mcp` bearer tokens are validated by calling the introspection endpoint.

### Mode B: JWKS verification

Set in `.env`:

```env
AUTH_MODE=jwks
AUTH_ISSUER_URL=http://localhost:8080/realms/master
AUTH_JWKS_URL=http://localhost:8080/realms/master/protocol/openid-connect/certs
AUTH_JWT_ALGORITHMS=RS256
```

In this mode, `/mcp` bearer tokens are validated locally against the issuer's public keys.

### OAuth endpoint behavior in external modes

When `AUTH_MODE` is not `self`, gateway OAuth endpoints (`/oauth/register`, `/oauth/token`, `/oauth/revoke`, `/oauth/introspect`) proxy to configured external endpoints when available.

## Security notes

- Replace `GATEWAY_SIGNING_SECRET` with a strong secret.
- Use HTTPS outside localhost.
- Keep token TTL short.
- Do not log bearer tokens or secrets.
- For production, prefer `introspection` or `jwks` mode against a dedicated authorization server.

## Notes

`self` mode remains useful for local development; external modes align better with enterprise OAuth architecture and MCP authorization guidance.
