"""FastAPI OpenAI-compatible reverse proxy with reversible PII tokenization."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from pii_airlock import __version__
from pii_airlock.vault import EphemeralVaultStore, SessionVault, StreamingRehydrator


def _sanitize_messages(
    messages: list[dict[str, Any]],
    vault: SessionVault,
    *,
    strict_checksum: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Sanitize message contents in-place on a shallow copy, returning total entities masked."""
    total_masked = 0
    sanitized_messages: list[dict[str, Any]] = []

    for msg in messages:
        new_msg = dict(msg)
        content = msg.get("content")
        if isinstance(content, str):
            new_content, count = vault.sanitize(content, strict_checksum=strict_checksum)
            new_msg["content"] = new_content
            total_masked += count
        elif isinstance(content, list):
            new_parts: list[Any] = []
            for part in content:
                if (
                    isinstance(part, dict)
                    and part.get("type") == "text"
                    and isinstance(part.get("text"), str)
                ):
                    new_part = dict(part)
                    new_text, count = vault.sanitize(part["text"], strict_checksum=strict_checksum)
                    new_part["text"] = new_text
                    total_masked += count
                    new_parts.append(new_part)
                else:
                    new_parts.append(part)
            new_msg["content"] = new_parts
        sanitized_messages.append(new_msg)

    return sanitized_messages, total_masked


def _rehydrate_json_response(payload: dict[str, Any], vault: SessionVault) -> dict[str, Any]:
    """Re-hydrate assistant message content and tool arguments in an OpenAI JSON response."""
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return payload

    for choice in choices:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        if not isinstance(message, dict):
            continue
        if isinstance(message.get("content"), str):
            message["content"] = vault.rehydrate(message["content"])
        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                    args = tc["function"].get("arguments")
                    if isinstance(args, str):
                        tc["function"]["arguments"] = vault.rehydrate(args)
    return payload


def _forward_headers(request: Request) -> dict[str, str]:
    """Forward safe auth/content headers to upstream without leaking hop-by-hop headers."""
    headers: dict[str, str] = {"content-type": "application/json"}
    auth = request.headers.get("authorization")
    if auth:
        headers["authorization"] = auth
    api_key = request.headers.get("x-api-key")
    if api_key:
        headers["x-api-key"] = api_key
    return headers


def create_app(
    *,
    upstream_url: str = "https://api.openai.com/v1",
    ttl_seconds: float = 300.0,
    strict_checksum: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create the pii-airlock FastAPI reverse proxy application."""
    app = FastAPI(title="pii-airlock", version=__version__)
    vault_store = EphemeralVaultStore(ttl_seconds=ttl_seconds)
    base_url = upstream_url.rstrip("/")

    app.state.vault_store = vault_store

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "vault": vault_store.stats(),
        }

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        x_airlock_session: str | None = Header(default=None),
    ) -> Any:
        t0 = time.perf_counter()
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON request body") from exc

        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            raise HTTPException(status_code=400, detail="Request must include a 'messages' array")

        ephemeral_request = x_airlock_session is None
        session_id = x_airlock_session or f"req-{uuid.uuid4().hex}"
        vault = vault_store.get_session(session_id)

        sanitized_messages, masked_count = _sanitize_messages(
            body["messages"], vault, strict_checksum=strict_checksum
        )
        upstream_payload = dict(body)
        upstream_payload["messages"] = sanitized_messages
        intercept_ms = (time.perf_counter() - t0) * 1000.0

        is_stream = bool(body.get("stream", False))
        upstream_endpoint = f"{base_url}/chat/completions"
        headers = _forward_headers(request)

        if not is_stream:
            try:
                async with httpx.AsyncClient(transport=transport, timeout=60.0) as client:
                    resp = await client.post(
                        upstream_endpoint, json=upstream_payload, headers=headers
                    )
                if resp.status_code >= 400:
                    return JSONResponse(status_code=resp.status_code, content=resp.json())
                data = _rehydrate_json_response(resp.json(), vault)
            finally:
                if ephemeral_request:
                    vault_store.drop_session(session_id)

            total_ms = (time.perf_counter() - t0) * 1000.0
            return JSONResponse(
                content=data,
                headers={
                    "X-Airlock-Session": session_id,
                    "X-Airlock-Entities-Masked": str(masked_count),
                    "X-Airlock-Intercept-Ms": f"{intercept_ms:.3f}",
                    "X-Airlock-Latency-Ms": f"{total_ms:.3f}",
                },
            )

        async def sse_generator() -> AsyncIterator[bytes]:
            rehydrators: dict[int, StreamingRehydrator] = {}
            try:
                async with httpx.AsyncClient(transport=transport, timeout=60.0) as client:
                    async with client.stream(
                        "POST", upstream_endpoint, json=upstream_payload, headers=headers
                    ) as resp:
                        async for line in resp.aiter_lines():
                            if not line:
                                continue
                            if not line.startswith("data:"):
                                yield (line + "\n\n").encode("utf-8")
                                continue
                            raw_data = line[5:].strip()
                            if raw_data == "[DONE]":
                                for idx, rehydrator in rehydrators.items():
                                    tail = rehydrator.flush()
                                    if tail:
                                        flush_chunk = {
                                            "choices": [{"index": idx, "delta": {"content": tail}}]
                                        }
                                        yield f"data: {json.dumps(flush_chunk)}\n\n".encode()
                                yield b"data: [DONE]\n\n"
                                break
                            try:
                                chunk = json.loads(raw_data)
                            except json.JSONDecodeError:
                                yield (line + "\n\n").encode("utf-8")
                                continue

                            for choice in chunk.get("choices", []):
                                idx = int(choice.get("index", 0))
                                delta = choice.get("delta")
                                if isinstance(delta, dict) and isinstance(
                                    delta.get("content"), str
                                ):
                                    rehydrator = rehydrators.setdefault(
                                        idx, StreamingRehydrator(vault)
                                    )
                                    delta["content"] = rehydrator.feed(delta["content"])
                            yield f"data: {json.dumps(chunk)}\n\n".encode()
            finally:
                if ephemeral_request:
                    vault_store.drop_session(session_id)

        return StreamingResponse(
            sse_generator(),
            media_type="text/event-stream",
            headers={
                "X-Airlock-Session": session_id,
                "X-Airlock-Entities-Masked": str(masked_count),
                "X-Airlock-Intercept-Ms": f"{intercept_ms:.3f}",
            },
        )

    return app
