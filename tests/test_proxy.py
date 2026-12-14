"""Integration tests for FastAPI proxy JSON and SSE streaming endpoints."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from pii_airlock.proxy import create_app


def _make_mock_upstream(seen_payloads: list[dict]) -> FastAPI:
    upstream = FastAPI()

    @upstream.post("/v1/chat/completions")
    async def completions(request: Request):
        body = await request.json()
        seen_payloads.append(body)
        if body.get("stream"):
            async def gen():
                chunks = [
                    {"choices": [{"index": 0, "delta": {"content": "Hello [PA"}}]},
                    {"choices": [{"index": 0, "delta": {"content": "N_1], UPI [UPI_1]"}}]},
                ]
                for c in chunks:
                    yield f"data: {json.dumps(c)}\n\n".encode()
                yield b"data: [DONE]\n\n"

            return StreamingResponse(gen(), media_type="text/event-stream")

        return {
            "id": "chatcmpl-test",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Verified [PAN_1] and [UPI_1].",
                    },
                }
            ],
        }

    return upstream


@pytest.mark.asyncio
async def test_proxy_json_roundtrip_and_zeroization() -> None:
    seen: list[dict] = []
    upstream_app = _make_mock_upstream(seen)
    proxy_app = create_app(
        upstream_url="http://mock/v1",
        transport=httpx.ASGITransport(app=upstream_app),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=proxy_app), base_url="http://airlock"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "Check ABCPK1234F and raj@okicici"}],
            },
        )
        health = (await client.get("/healthz")).json()

    assert resp.status_code == 200
    assert seen[0]["messages"][0]["content"] == "Check [PAN_1] and [UPI_1]"
    assert resp.json()["choices"][0]["message"]["content"] == "Verified ABCPK1234F and raj@okicici."
    assert resp.headers["X-Airlock-Entities-Masked"] == "2"
    assert health["vault"]["active_sessions"] == 0
    assert health["vault"]["zeroized_sessions"] == 1


@pytest.mark.asyncio
async def test_proxy_sse_streaming_rehydration() -> None:
    seen: list[dict] = []
    upstream_app = _make_mock_upstream(seen)
    proxy_app = create_app(
        upstream_url="http://mock/v1",
        transport=httpx.ASGITransport(app=upstream_app),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=proxy_app), base_url="http://airlock"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "Check ABCPK1234F and raj@okicici"}],
            },
        )

    assert resp.status_code == 200
    reconstructed = []
    for line in resp.text.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            chunk = json.loads(line[6:])
            content = chunk["choices"][0]["delta"].get("content", "")
            reconstructed.append(content)

    assert "".join(reconstructed) == "Hello ABCPK1234F, UPI raj@okicici"
