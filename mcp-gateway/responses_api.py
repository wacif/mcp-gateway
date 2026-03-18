import asyncio
import json
import os
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from openai import OpenAI


@dataclass
class ResponsesConfig:
    openai_api_key: str
    openai_model: str
    openai_base_url: str
    openai_mcp_server_label: str
    openai_mcp_require_approval: str
    mcp_public_resource_url: str
    mcp_allowed_tools_catalog: list[str]

    @classmethod
    def from_env(cls, default_resource_url: str) -> "ResponsesConfig":
        return cls(
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            openai_model=os.getenv("OPENAI_MODEL", "gpt-5.4-nano"),
            openai_base_url=os.getenv("OPENAI_BASE_URL", "").strip(),
            openai_mcp_server_label=os.getenv("OPENAI_MCP_SERVER_LABEL", "secured-mcp").strip()
            or "secured-mcp",
            openai_mcp_require_approval=os.getenv("OPENAI_MCP_REQUIRE_APPROVAL", "never").strip()
            or "never",
            mcp_public_resource_url=os.getenv("MCP_PUBLIC_RESOURCE_URL", default_resource_url).rstrip("/"),
            mcp_allowed_tools_catalog=[
                value.strip()
                for value in os.getenv(
                    "MCP_ALLOWED_TOOLS_CATALOG",
                    "get_weather,search_database,send_email,fetch_analytics,generate_report",
                ).split(",")
                if value.strip()
            ],
        )

    def health_payload(self) -> dict[str, Any]:
        return {
            "configured": bool(self.openai_api_key),
            "model": self.openai_model,
            "mcp_public_resource_url": self.mcp_public_resource_url,
            "allowed_tools_catalog": self.mcp_allowed_tools_catalog,
        }


def _openai_client(config: ResponsesConfig) -> OpenAI:
    kwargs: dict[str, Any] = {"api_key": config.openai_api_key}
    if config.openai_base_url:
        kwargs["base_url"] = config.openai_base_url
    return OpenAI(**kwargs)


def _responses_endpoint(config: ResponsesConfig) -> str:
    if config.openai_base_url:
        base = config.openai_base_url.rstrip("/")
        if base.endswith("/v1"):
            return f"{base}/responses"
        return f"{base}/v1/responses"
    return "https://api.openai.com/v1/responses"


def _normalize_openai_payload(response_obj: Any) -> dict[str, Any]:
    if hasattr(response_obj, "model_dump"):
        return response_obj.model_dump()
    return json.loads(json.dumps(response_obj))


def _call_openai_responses_fallback(config: ResponsesConfig, payload: dict[str, Any]) -> dict[str, Any]:
    endpoint = _responses_endpoint(config)
    try:
        with httpx.Client(timeout=httpx.Timeout(90.0)) as client:
            res = client.post(
                endpoint,
                headers={
                    "Authorization": f"Bearer {config.openai_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "openai_upstream_error", "error_description": str(exc)},
        )

    body_text = res.text or ""
    if res.status_code >= 400:
        try:
            body_json = res.json()
        except Exception:
            body_json = {"message": body_text[:500]}

        upstream_message = ""
        if isinstance(body_json, dict):
            error_obj = body_json.get("error")
            if isinstance(error_obj, dict):
                upstream_message = str(error_obj.get("message") or "").strip()

        description = "OpenAI request failed"
        if upstream_message:
            description = f"OpenAI request failed: {upstream_message}"

        raise HTTPException(
            status_code=502,
            detail={
                "error": "openai_upstream_error",
                "error_description": description,
                "upstream_status": res.status_code,
                "upstream_body": body_json,
            },
        )

    try:
        return res.json()
    except Exception:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "openai_upstream_error",
                "error_description": "OpenAI returned non-JSON response",
                "upstream_status": res.status_code,
                "upstream_body": body_text[:500],
            },
        )


def _filter_allowed_tools(requested: Any, catalog: list[str]) -> list[str]:
    catalog_set = set(catalog)
    if requested is None:
        return list(catalog_set)
    if not isinstance(requested, list):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_allowed_tools",
                "error_description": "allowed_tools must be an array of tool names",
            },
        )

    normalized = [str(item).strip() for item in requested if str(item).strip()]
    invalid = [name for name in normalized if name not in catalog_set]
    if invalid:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_allowed_tools",
                "error_description": f"Unknown tool names: {', '.join(invalid)}",
            },
        )

    return normalized


def _is_loopback_mcp_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").strip().lower()
    except Exception:
        return False
    return host in {"localhost", "127.0.0.1", "::1"}


def create_responses_router(
    config: ResponsesConfig,
    required_scope: str,
    read_body_as_dict: Callable[[Request], Awaitable[dict[str, Any]]],
    get_bearer_token: Callable[[Request], str],
    verify_access_token: Callable[[str, str | None], Awaitable[dict[str, Any]]],
) -> APIRouter:
    router = APIRouter()

    @router.post("/llm/responses")
    async def llm_responses(request: Request):
        if not config.openai_api_key:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "openai_not_configured",
                    "error_description": "Set OPENAI_API_KEY in environment",
                },
            )

        bearer = get_bearer_token(request)
        await verify_access_token(bearer, required_scope=required_scope)

        body = await read_body_as_dict(request)
        model = str(body.get("model") or config.openai_model)
        input_value = body.get("input")
        if input_value is None:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_request", "error_description": "Missing required field: input"},
            )

        allowed_tools = _filter_allowed_tools(body.get("allowed_tools"), config.mcp_allowed_tools_catalog)
        include_mcp = bool(body.get("use_mcp", True))

        if include_mcp and _is_loopback_mcp_url(config.mcp_public_resource_url):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "invalid_mcp_public_resource_url",
                    "error_description": (
                        "MCP_PUBLIC_RESOURCE_URL points to localhost/loopback, which OpenAI cannot reach. "
                        "Set it to a public HTTPS URL (for example via cloudflared or ngrok)."
                    ),
                },
            )

        payload: dict[str, Any] = {
            "model": model,
            "input": input_value,
        }

        if include_mcp and allowed_tools:
            payload["tools"] = [
                {
                    "type": "mcp",
                    "server_label": config.openai_mcp_server_label,
                    "server_url": config.mcp_public_resource_url,
                    "authorization": bearer,
                    "allowed_tools": allowed_tools,
                    "require_approval": config.openai_mcp_require_approval,
                }
            ]

        for key in [
            "instructions",
            "previous_response_id",
            "metadata",
            "store",
            "max_output_tokens",
            "temperature",
            "top_p",
            "reasoning",
            "text",
        ]:
            if key in body:
                payload[key] = body[key]

        try:
            client = _openai_client(config)
            response_obj = await asyncio.to_thread(client.responses.create, **payload)
            return JSONResponse(status_code=200, content=_normalize_openai_payload(response_obj))
        except Exception as exc:
            if "Connection error" in str(exc):
                fallback_payload = await asyncio.to_thread(_call_openai_responses_fallback, config, payload)
                return JSONResponse(status_code=200, content=fallback_payload)
            raise HTTPException(
                status_code=502,
                detail={"error": "openai_upstream_error", "error_description": str(exc)},
            )

    return router