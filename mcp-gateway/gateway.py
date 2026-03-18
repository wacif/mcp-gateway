#!/usr/bin/env python3
import base64
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from responses_api import ResponsesConfig, create_responses_router

logging.basicConfig(level=logging.INFO, format="[GW] %(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

ENV_PATH = os.path.join(os.path.dirname(__file__), "..", ".env")
load_dotenv(ENV_PATH)

PORT = int(os.getenv("PORT", "3000"))
BASE_URL = os.getenv("BASE_URL", f"http://localhost:{PORT}").rstrip("/")
RESOURCE_PATH = os.getenv("MCP_RESOURCE_PATH", "/mcp")
RESOURCE_URL = os.getenv("MCP_RESOURCE_URL", f"{BASE_URL}{RESOURCE_PATH}").rstrip("/")
UPSTREAM_MCP_URL = os.getenv("UPSTREAM_MCP_URL", "http://127.0.0.1:8000/mcp").strip()
MCP_PUBLIC_RESOURCE_URL = os.getenv("MCP_PUBLIC_RESOURCE_URL", RESOURCE_URL).rstrip("/")

TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "3600"))
MCP_REQUIRED_SCOPE = os.getenv("MCP_REQUIRED_SCOPE", "mcp:tools").strip() or "mcp:tools"
SIGNING_SECRET = os.getenv("GATEWAY_SIGNING_SECRET", "dev-change-me").strip()
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256").strip() or "HS256"
ENABLE_DCR = os.getenv("ENABLE_DYNAMIC_CLIENT_REGISTRATION", "true").lower() in {
    "1",
    "true",
    "yes",
    "on",
}

AUTH_MODE = os.getenv("AUTH_MODE", "self").strip().lower()
AUTH_ISSUER_URL = os.getenv("AUTH_ISSUER_URL", BASE_URL).strip().rstrip("/")
AUTH_VERIFY_TLS = os.getenv("AUTH_VERIFY_TLS", "true").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

AUTH_AUTHORIZATION_ENDPOINT = os.getenv("AUTH_AUTHORIZATION_ENDPOINT", "").strip()
AUTH_TOKEN_ENDPOINT = os.getenv("AUTH_TOKEN_ENDPOINT", "").strip()
AUTH_REGISTRATION_ENDPOINT = os.getenv("AUTH_REGISTRATION_ENDPOINT", "").strip()
AUTH_REVOCATION_ENDPOINT = os.getenv("AUTH_REVOCATION_ENDPOINT", "").strip()
AUTH_INTROSPECTION_ENDPOINT = os.getenv("AUTH_INTROSPECTION_ENDPOINT", "").strip()
AUTH_JWKS_URL = os.getenv("AUTH_JWKS_URL", "").strip()
AUTH_JWT_ALGORITHMS = [
    value.strip() for value in os.getenv("AUTH_JWT_ALGORITHMS", "RS256").split(",") if value.strip()
]

OAUTH_CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "").strip()
OAUTH_CLIENT_SECRET = os.getenv("OAUTH_CLIENT_SECRET", "").strip()
RESPONSES_CONFIG = ResponsesConfig.from_env(MCP_PUBLIC_RESOURCE_URL)

if AUTH_MODE not in {"self", "introspection", "jwks"}:
    logger.warning("Invalid AUTH_MODE=%s, falling back to self", AUTH_MODE)
    AUTH_MODE = "self"

if SIGNING_SECRET == "dev-change-me" and AUTH_MODE == "self":
    logger.warning("Using default GATEWAY_SIGNING_SECRET. Set a strong secret in production.")


def _join(base: str, suffix: str) -> str:
    return f"{base.rstrip('/')}/{suffix.lstrip('/')}"


def _is_keycloak_issuer(url: str) -> bool:
    return "/realms/" in url


def _default_keycloak_endpoint(issuer: str, kind: str) -> str:
    if not _is_keycloak_issuer(issuer):
        return ""
    mapping = {
        "authorization": "protocol/openid-connect/auth",
        "token": "protocol/openid-connect/token",
        "registration": "clients-registrations/openid-connect",
        "revocation": "protocol/openid-connect/revoke",
        "introspection": "protocol/openid-connect/token/introspect",
        "jwks": "protocol/openid-connect/certs",
    }
    suffix = mapping.get(kind, "")
    return _join(issuer, suffix) if suffix else ""


if not AUTH_AUTHORIZATION_ENDPOINT:
    AUTH_AUTHORIZATION_ENDPOINT = _default_keycloak_endpoint(AUTH_ISSUER_URL, "authorization")
if not AUTH_TOKEN_ENDPOINT:
    AUTH_TOKEN_ENDPOINT = _default_keycloak_endpoint(AUTH_ISSUER_URL, "token")
if not AUTH_REGISTRATION_ENDPOINT:
    AUTH_REGISTRATION_ENDPOINT = _default_keycloak_endpoint(AUTH_ISSUER_URL, "registration")
if not AUTH_REVOCATION_ENDPOINT:
    AUTH_REVOCATION_ENDPOINT = _default_keycloak_endpoint(AUTH_ISSUER_URL, "revocation")
if not AUTH_INTROSPECTION_ENDPOINT:
    AUTH_INTROSPECTION_ENDPOINT = _default_keycloak_endpoint(AUTH_ISSUER_URL, "introspection")
if not AUTH_JWKS_URL:
    AUTH_JWKS_URL = _default_keycloak_endpoint(AUTH_ISSUER_URL, "jwks")

app = FastAPI(title="MCP OAuth Gateway")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Mcp-Session-Id", "mcp-session-id"],
)


@dataclass
class ClientRecord:
    client_id: str
    client_secret: str
    scope: str
    client_name: str
    created_at: int


clients: dict[str, ClientRecord] = {}
revoked_jti: set[str] = set()


def now_ts() -> int:
    return int(time.time())


def parse_scope(scope: str | None) -> list[str]:
    if not scope:
        return []
    return [item for item in scope.strip().split() if item]


def normalize_form_body(raw: bytes) -> dict[str, Any]:
    decoded = raw.decode("utf-8", errors="ignore")
    parsed = parse_qs(decoded, keep_blank_values=True)
    return {key: values[0] if values else "" for key, values in parsed.items()}


async def read_body_as_dict(request: Request) -> dict[str, Any]:
    raw = await request.body()
    ctype = request.headers.get("content-type", "").lower()

    if "application/json" in ctype:
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
            return payload if isinstance(payload, dict) else {}
        except json.JSONDecodeError:
            return {}

    if "application/x-www-form-urlencoded" in ctype:
        return normalize_form_body(raw)

    if not raw:
        return {}

    try:
        payload = json.loads(raw.decode("utf-8"))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return normalize_form_body(raw)


def challenge_headers() -> dict[str, str]:
    metadata_url = f"{BASE_URL}/.well-known/oauth-protected-resource"
    return {
        "WWW-Authenticate": f'Bearer realm="mcp", resource_metadata="{metadata_url}"'
    }


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={"error": "invalid_token", "error_description": detail},
        headers=challenge_headers(),
    )


def bad_client(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={"error": "invalid_client", "error_description": detail},
    )


def not_configured(detail: str) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={"error": "server_misconfigured", "error_description": detail},
    )


def extract_basic_client_auth(header_value: str | None) -> tuple[str | None, str | None]:
    if not header_value:
        return None, None
    prefix = "basic "
    if not header_value.lower().startswith(prefix):
        return None, None
    token = header_value[len(prefix):].strip()
    try:
        decoded = base64.b64decode(token).decode("utf-8")
        if ":" not in decoded:
            return None, None
        client_id, client_secret = decoded.split(":", 1)
        return client_id, client_secret
    except Exception:
        return None, None


def verify_client_credentials(client_id: str | None, client_secret: str | None) -> ClientRecord:
    if not client_id or not client_secret:
        raise bad_client("Missing client credentials")

    record = clients.get(client_id)
    if not record:
        raise bad_client("Unknown client_id")

    if not secrets.compare_digest(record.client_secret, client_secret):
        raise bad_client("Invalid client_secret")

    return record


def issue_access_token(client: ClientRecord, scope: str) -> dict[str, Any]:
    iat = now_ts()
    exp = iat + TOKEN_TTL_SECONDS
    jti = secrets.token_urlsafe(18)

    claims = {
        "iss": BASE_URL,
        "aud": [BASE_URL, RESOURCE_URL],
        "sub": client.client_id,
        "client_id": client.client_id,
        "scope": scope,
        "iat": iat,
        "exp": exp,
        "jti": jti,
        "typ": "Bearer",
    }

    token = jwt.encode(claims, SIGNING_SECRET, algorithm=JWT_ALGORITHM)
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL_SECONDS,
        "scope": scope,
    }


def decode_local_token(token: str, verify_exp: bool = True) -> dict[str, Any]:
    options = {"verify_exp": verify_exp}
    return jwt.decode(
        token,
        SIGNING_SECRET,
        algorithms=[JWT_ALGORITHM],
        issuer=BASE_URL,
        audience=[BASE_URL, RESOURCE_URL],
        options=options,
    )


def audience_allowed(aud: Any) -> bool:
    allowed = {BASE_URL, RESOURCE_URL}
    if isinstance(aud, str):
        return aud in allowed
    if isinstance(aud, list):
        return any(item in allowed for item in aud if isinstance(item, str))
    return False


def require_external_client_credentials() -> tuple[str, str]:
    if not OAUTH_CLIENT_ID or not OAUTH_CLIENT_SECRET:
        raise not_configured("Set OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET for external auth modes")
    return OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET


def verify_access_token_self(token: str, required_scope: str | None = None) -> dict[str, Any]:
    try:
        payload = decode_local_token(token, verify_exp=True)
    except jwt.ExpiredSignatureError:
        raise unauthorized("Token expired")
    except Exception:
        raise unauthorized("Invalid bearer token")

    jti = str(payload.get("jti") or "")
    if jti and jti in revoked_jti:
        raise unauthorized("Token revoked")

    token_scopes = set(parse_scope(str(payload.get("scope") or "")))
    if required_scope and required_scope not in token_scopes:
        raise unauthorized(f"Missing required scope: {required_scope}")

    return payload


async def verify_access_token_introspection(token: str, required_scope: str | None = None) -> dict[str, Any]:
    if not AUTH_INTROSPECTION_ENDPOINT:
        raise not_configured("AUTH_INTROSPECTION_ENDPOINT is required for AUTH_MODE=introspection")

    client_id, client_secret = require_external_client_credentials()

    form = {
        "token": token,
        "client_id": client_id,
        "client_secret": client_secret,
    }

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0), verify=AUTH_VERIFY_TLS) as client:
            res = await client.post(
                AUTH_INTROSPECTION_ENDPOINT,
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
    except Exception:
        raise unauthorized("Token introspection request failed")

    if res.status_code != 200:
        raise unauthorized("Token introspection failed")

    try:
        data = res.json()
    except Exception:
        raise unauthorized("Invalid introspection response")

    if not data.get("active", False):
        raise unauthorized("Inactive token")

    if AUTH_ISSUER_URL and data.get("iss") and str(data.get("iss")).rstrip("/") != AUTH_ISSUER_URL:
        raise unauthorized("Token issuer mismatch")

    if not audience_allowed(data.get("aud")):
        raise unauthorized("Token audience is not allowed")

    token_scopes = set(parse_scope(str(data.get("scope") or "")))
    if required_scope and required_scope not in token_scopes:
        raise unauthorized(f"Missing required scope: {required_scope}")

    return data


def verify_access_token_jwks(token: str, required_scope: str | None = None) -> dict[str, Any]:
    if not AUTH_JWKS_URL:
        raise not_configured("AUTH_JWKS_URL is required for AUTH_MODE=jwks")

    try:
        jwk_client = jwt.PyJWKClient(AUTH_JWKS_URL)
        signing_key = jwk_client.get_signing_key_from_jwt(token)

        kwargs: dict[str, Any] = {
            "key": signing_key.key,
            "algorithms": AUTH_JWT_ALGORITHMS or ["RS256"],
            "audience": [BASE_URL, RESOURCE_URL],
        }
        if AUTH_ISSUER_URL:
            kwargs["issuer"] = AUTH_ISSUER_URL

        payload = jwt.decode(token, **kwargs)
    except jwt.ExpiredSignatureError:
        raise unauthorized("Token expired")
    except Exception:
        raise unauthorized("Invalid bearer token")

    token_scopes = set(parse_scope(str(payload.get("scope") or "")))
    if required_scope and required_scope not in token_scopes:
        raise unauthorized(f"Missing required scope: {required_scope}")

    return payload


async def verify_access_token(token: str, required_scope: str | None = None) -> dict[str, Any]:
    if AUTH_MODE == "self":
        return verify_access_token_self(token, required_scope=required_scope)
    if AUTH_MODE == "introspection":
        return await verify_access_token_introspection(token, required_scope=required_scope)
    if AUTH_MODE == "jwks":
        return verify_access_token_jwks(token, required_scope=required_scope)
    raise unauthorized("Unsupported auth mode")


def redacted(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def local_authorization_server_url() -> str:
    return BASE_URL


def effective_authorization_server_url() -> str:
    if AUTH_MODE == "self":
        return local_authorization_server_url()
    return AUTH_ISSUER_URL or local_authorization_server_url()


async def proxy_external_oauth(request: Request, endpoint: str) -> Response:
    if not endpoint:
        raise HTTPException(
            status_code=501,
            detail={
                "error": "not_supported",
                "error_description": "Endpoint is not configured for external auth mode",
            },
        )

    body = await request.body()
    headers: dict[str, str] = {}
    for header_name in ["content-type", "authorization", "accept"]:
        value = request.headers.get(header_name)
        if value:
            headers[header_name] = value

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(30.0), verify=AUTH_VERIFY_TLS) as client:
            upstream = await client.request(
                method=request.method,
                url=endpoint,
                params=request.query_params,
                headers=headers,
                content=body,
            )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "upstream_oauth_error", "error_description": str(exc)},
        )

    resp_headers: dict[str, str] = {}
    for key in ["content-type", "cache-control"]:
        value = upstream.headers.get(key)
        if value:
            resp_headers[key] = value

    return Response(content=upstream.content, status_code=upstream.status_code, headers=resp_headers)


@app.get("/")
def root() -> dict[str, Any]:
    return {
        "service": "MCP OAuth Gateway",
        "resource": RESOURCE_URL,
        "auth_mode": AUTH_MODE,
        "authorization_server": effective_authorization_server_url(),
        "endpoints": {
            "prm": f"{BASE_URL}/.well-known/oauth-protected-resource",
            "auth_server": f"{BASE_URL}/.well-known/oauth-authorization-server",
            "register": f"{BASE_URL}/oauth/register",
            "token": f"{BASE_URL}/oauth/token",
            "revoke": f"{BASE_URL}/oauth/revoke",
            "introspect": f"{BASE_URL}/oauth/introspect",
            "mcp": RESOURCE_URL,
        },
    }


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "resource_url": RESOURCE_URL,
        "upstream_mcp_url": UPSTREAM_MCP_URL,
        "required_scope": MCP_REQUIRED_SCOPE,
        "auth_mode": AUTH_MODE,
        "authorization_server": effective_authorization_server_url(),
        "dynamic_client_registration": ENABLE_DCR if AUTH_MODE == "self" else bool(AUTH_REGISTRATION_ENDPOINT),
        "clients_registered": len(clients),
        "revoked_tokens": len(revoked_jti),
        "signing_secret": redacted(SIGNING_SECRET) if AUTH_MODE == "self" else None,
        "auth_endpoints": {
            "authorization_endpoint": AUTH_AUTHORIZATION_ENDPOINT or None,
            "token_endpoint": AUTH_TOKEN_ENDPOINT or None,
            "registration_endpoint": AUTH_REGISTRATION_ENDPOINT or None,
            "revocation_endpoint": AUTH_REVOCATION_ENDPOINT or None,
            "introspection_endpoint": AUTH_INTROSPECTION_ENDPOINT or None,
            "jwks_url": AUTH_JWKS_URL or None,
        },
        "responses_api": {
            **RESPONSES_CONFIG.health_payload(),
        },
    }


@app.get("/.well-known/oauth-protected-resource")
def protected_resource_metadata() -> dict[str, Any]:
    return {
        "resource": RESOURCE_URL,
        "authorization_servers": [effective_authorization_server_url()],
        "scopes_supported": [MCP_REQUIRED_SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "MCP Gateway Protected Resource",
    }


@app.get("/.well-known/oauth-authorization-server")
def authorization_server_metadata() -> dict[str, Any]:
    if AUTH_MODE == "self":
        return {
            "issuer": BASE_URL,
            "authorization_endpoint": None,
            "token_endpoint": f"{BASE_URL}/oauth/token",
            "registration_endpoint": f"{BASE_URL}/oauth/register" if ENABLE_DCR else None,
            "revocation_endpoint": f"{BASE_URL}/oauth/revoke",
            "introspection_endpoint": f"{BASE_URL}/oauth/introspect",
            "grant_types_supported": ["client_credentials"],
            "response_types_supported": ["token"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "scopes_supported": [MCP_REQUIRED_SCOPE],
        }

    return {
        "issuer": AUTH_ISSUER_URL,
        "authorization_endpoint": AUTH_AUTHORIZATION_ENDPOINT or None,
        "token_endpoint": AUTH_TOKEN_ENDPOINT or None,
        "registration_endpoint": AUTH_REGISTRATION_ENDPOINT or None,
        "revocation_endpoint": AUTH_REVOCATION_ENDPOINT or None,
        "introspection_endpoint": AUTH_INTROSPECTION_ENDPOINT or None,
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "scopes_supported": [MCP_REQUIRED_SCOPE],
    }


@app.post("/oauth/register")
async def oauth_register(request: Request):
    if AUTH_MODE != "self":
        return await proxy_external_oauth(request, AUTH_REGISTRATION_ENDPOINT)

    if not ENABLE_DCR:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "access_denied",
                "error_description": "Dynamic client registration is disabled",
            },
        )

    body = await read_body_as_dict(request)
    requested_scope = str(body.get("scope") or MCP_REQUIRED_SCOPE).strip() or MCP_REQUIRED_SCOPE
    requested_scopes = parse_scope(requested_scope)
    allowed_scopes = {MCP_REQUIRED_SCOPE}
    if any(scope not in allowed_scopes for scope in requested_scopes):
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_scope", "error_description": "Unsupported scope requested"},
        )

    grant_types = body.get("grant_types")
    if grant_types and "client_credentials" not in grant_types:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_client_metadata", "error_description": "Only client_credentials is supported"},
        )

    client_id = f"mcp_{secrets.token_urlsafe(10)}"
    client_secret = secrets.token_urlsafe(24)
    created = now_ts()

    record = ClientRecord(
        client_id=client_id,
        client_secret=client_secret,
        scope=requested_scope,
        client_name=str(body.get("client_name") or "MCP Client"),
        created_at=created,
    )
    clients[client_id] = record

    return {
        "client_id": record.client_id,
        "client_secret": record.client_secret,
        "client_id_issued_at": record.created_at,
        "client_secret_expires_at": 0,
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_post",
        "scope": record.scope,
    }


@app.post("/oauth/token")
async def oauth_token(request: Request):
    if AUTH_MODE != "self":
        return await proxy_external_oauth(request, AUTH_TOKEN_ENDPOINT)

    body = await read_body_as_dict(request)

    basic_id, basic_secret = extract_basic_client_auth(request.headers.get("authorization"))
    client_id = body.get("client_id") or basic_id
    client_secret = body.get("client_secret") or basic_secret

    grant_type = str(body.get("grant_type") or "").strip()
    if grant_type != "client_credentials":
        raise HTTPException(
            status_code=400,
            detail={
                "error": "unsupported_grant_type",
                "error_description": "Only client_credentials is supported",
            },
        )

    client = verify_client_credentials(str(client_id or ""), str(client_secret or ""))

    requested_scope = str(body.get("scope") or client.scope).strip() or client.scope
    requested_scopes = set(parse_scope(requested_scope))
    client_scopes = set(parse_scope(client.scope))
    if requested_scopes and not requested_scopes.issubset(client_scopes):
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_scope", "error_description": "Scope exceeds client registration"},
        )

    effective_scope = " ".join(sorted(requested_scopes)) if requested_scopes else client.scope
    return issue_access_token(client, effective_scope)


@app.post("/oauth/revoke")
async def oauth_revoke(request: Request):
    if AUTH_MODE != "self":
        return await proxy_external_oauth(request, AUTH_REVOCATION_ENDPOINT)

    body = await read_body_as_dict(request)
    token = str(body.get("token") or "").strip()
    if token:
        try:
            payload = decode_local_token(token, verify_exp=False)
            jti = str(payload.get("jti") or "")
            if jti:
                revoked_jti.add(jti)
        except Exception:
            pass
    return Response(status_code=200)


@app.post("/oauth/introspect")
async def oauth_introspect(request: Request):
    if AUTH_MODE != "self":
        return await proxy_external_oauth(request, AUTH_INTROSPECTION_ENDPOINT)

    body = await read_body_as_dict(request)

    basic_id, basic_secret = extract_basic_client_auth(request.headers.get("authorization"))
    client_id = body.get("client_id") or basic_id
    client_secret = body.get("client_secret") or basic_secret
    verify_client_credentials(str(client_id or ""), str(client_secret or ""))

    token = str(body.get("token") or "").strip()
    if not token:
        return {"active": False}

    try:
        payload = decode_local_token(token, verify_exp=True)
        jti = str(payload.get("jti") or "")
        if jti and jti in revoked_jti:
            return {"active": False}

        return {
            "active": True,
            "scope": payload.get("scope", ""),
            "client_id": payload.get("client_id"),
            "token_type": payload.get("typ", "Bearer"),
            "exp": payload.get("exp"),
            "iat": payload.get("iat"),
            "iss": payload.get("iss"),
            "aud": payload.get("aud"),
            "sub": payload.get("sub"),
            "jti": payload.get("jti"),
        }
    except Exception:
        return {"active": False}


def get_bearer_token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise unauthorized("Missing bearer token")
    token = auth[7:].strip()
    if not token:
        raise unauthorized("Missing bearer token")
    return token


def build_upstream_headers(request: Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    passthrough = ["content-type", "accept", "mcp-session-id", "last-event-id"]
    for key in passthrough:
        value = request.headers.get(key)
        if value:
            headers[key] = value
    return headers


async def proxy_mcp_request(request: Request) -> Response:
    token = get_bearer_token(request)
    await verify_access_token(token, required_scope=MCP_REQUIRED_SCOPE)

    body = await request.body()
    headers = build_upstream_headers(request)

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0), verify=AUTH_VERIFY_TLS) as client:
            upstream = await client.request(
                method=request.method,
                url=UPSTREAM_MCP_URL,
                params=request.query_params,
                headers=headers,
                content=body,
            )
    except Exception as exc:
        logger.exception("Failed to reach upstream MCP server")
        raise HTTPException(
            status_code=502,
            detail={
                "error": "upstream_unavailable",
                "error_description": str(exc),
            },
        )

    response_headers: dict[str, str] = {}
    for key in ["content-type", "mcp-session-id", "cache-control"]:
        value = upstream.headers.get(key)
        if value:
            response_headers[key] = value

    return Response(content=upstream.content, status_code=upstream.status_code, headers=response_headers)


@app.post(RESOURCE_PATH)
async def mcp_post(request: Request):
    return await proxy_mcp_request(request)


@app.get(RESOURCE_PATH)
async def mcp_get(request: Request):
    return await proxy_mcp_request(request)


@app.delete(RESOURCE_PATH)
async def mcp_delete(request: Request):
    return await proxy_mcp_request(request)


@app.exception_handler(HTTPException)
async def http_exception_handler(_: Request, exc: HTTPException):
    headers = exc.headers or {}
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=headers)


app.include_router(
    create_responses_router(
        config=RESPONSES_CONFIG,
        required_scope=MCP_REQUIRED_SCOPE,
        read_body_as_dict=read_body_as_dict,
        get_bearer_token=get_bearer_token,
        verify_access_token=verify_access_token,
    )
)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
