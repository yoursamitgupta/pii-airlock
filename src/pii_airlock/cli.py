"""Typer CLI for pii-airlock: demo, serve, and scan."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import uvicorn
from fastapi import FastAPI, Request
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from pii_airlock import __version__
from pii_airlock.detectors import detect_entities
from pii_airlock.proxy import create_app
from pii_airlock.telemetry import build_report
from pii_airlock.vault import SessionVault

app = typer.Typer(
    name="pii-airlock",
    help="Reversible DPDP / GDPR Token Vault Proxy for OpenAI-compatible LLM APIs.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"pii-airlock {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """pii-airlock CLI."""


def _build_mock_upstream(captured_upstream: list[dict[str, Any]]) -> FastAPI:
    """Create an in-process mock OpenAI-compatible upstream LLM for `pii-airlock demo`."""
    mock = FastAPI()

    @mock.post("/v1/chat/completions")
    async def mock_completions(request: Request) -> dict[str, Any]:
        payload = await request.json()
        captured_upstream.append(payload)
        user_msg = payload["messages"][-1]["content"]
        # Upstream LLM only ever sees placeholders and reasons over them naturally
        reply = (
            "KYC & refund verification summary:\n"
            f"- Verified PAN: [PAN_1] and Aadhaar: [AADHAAR_1]\n"
            f"- Initiating refund to UPI [UPI_1] and notifying [PHONE_1] / [EMAIL_1].\n"
            f"- Prompt received by upstream: {user_msg}"
        )
        return {
            "id": "chatcmpl-demo-001",
            "object": "chat.completion",
            "model": payload.get("model", "gpt-4o-mini"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
        }

    return mock


async def _run_demo_flow() -> dict[str, Any]:
    captured: list[dict[str, Any]] = []
    mock_upstream = _build_mock_upstream(captured)
    upstream_transport = httpx.ASGITransport(app=mock_upstream)

    proxy_app = create_app(
        upstream_url="http://mock-upstream/v1",
        ttl_seconds=60.0,
        strict_checksum=True,
        transport=upstream_transport,
    )
    proxy_transport = httpx.ASGITransport(app=proxy_app)

    original_prompt = (
        "Process KYC refund for Rajesh Kumar: PAN ABCPK1234F, "
        "Aadhaar 4991 1866 5246, UPI rajesh.k@okicici, "
        "Phone +91 9876543210, Email rajesh.kumar@example.in."
    )

    t0 = time.perf_counter()
    async with httpx.AsyncClient(transport=proxy_transport, base_url="http://airlock") as client:
        response = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": original_prompt}],
            },
        )
    total_ms = (time.perf_counter() - t0) * 1000.0

    resp_json = response.json()
    sanitized_sent = captured[0]["messages"][0]["content"]
    rehydrated_reply = resp_json["choices"][0]["message"]["content"]
    intercept_ms = float(response.headers.get("X-Airlock-Intercept-Ms", "0.0"))
    masked_count = int(response.headers.get("X-Airlock-Entities-Masked", "0"))

    return {
        "original_prompt": original_prompt,
        "sanitized_sent": sanitized_sent,
        "rehydrated_reply": rehydrated_reply,
        "intercept_ms": intercept_ms,
        "total_roundtrip_ms": total_ms,
        "entities_masked": masked_count,
    }


@app.command()
def demo(
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable v1 JSON report."),
) -> None:
    """Run a 60-second local demo showing PII interception, sanitization, and re-hydration."""
    result = asyncio.run(_run_demo_flow())

    if json_output:
        report = build_report(
            metrics={
                "entities_masked": result["entities_masked"],
                "intercept_ms": round(result["intercept_ms"], 3),
                "total_roundtrip_ms": round(result["total_roundtrip_ms"], 3),
                "original_prompt": result["original_prompt"],
                "sanitized_sent": result["sanitized_sent"],
                "rehydrated_reply": result["rehydrated_reply"],
            },
            duration_ms=result["total_roundtrip_ms"],
        )
        typer.echo(json.dumps(report, indent=2))
        return

    table = Table(
        title="pii-airlock Live Demo (DPDP / GDPR Reversible Token Vault)",
        show_lines=True,
        header_style="bold cyan",
    )
    table.add_column("Stage", style="bold", width=22)
    table.add_column("Payload", overflow="fold")

    table.add_row(
        "1. Original Prompt\n(App → Airlock)",
        f"[red]{result['original_prompt']}[/red]",
    )
    table.add_row(
        "2. Sanitized Payload\n(Airlock → Upstream LLM)",
        f"[green]{result['sanitized_sent']}[/green]",
    )
    table.add_row(
        "3. Re-Hydrated Response\n(Airlock → App)",
        f"[cyan]{result['rehydrated_reply']}[/cyan]",
    )

    console.print(table)
    console.print(
        Panel.fit(
            f"[bold green]Entities Masked:[/bold green] {result['entities_masked']}  |  "
            f"[bold green]Intercept:[/bold green] {result['intercept_ms']:.2f} ms  |  "
            f"[bold green]Roundtrip:[/bold green] {result['total_roundtrip_ms']:.2f} ms  |  "
            f"[bold green]Vault:[/bold green] Zeroized",
            border_style="green",
        )
    )


@app.command()
def serve(
    upstream: str = typer.Option(
        "https://api.openai.com/v1",
        "--upstream",
        envvar="AIRLOCK_UPSTREAM_URL",
        help="Upstream OpenAI-compatible base URL.",
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8080, "--port", help="Bind port."),
    ttl: float = typer.Option(300.0, "--ttl", help="Session vault TTL in seconds."),
    no_strict_checksum: bool = typer.Option(
        False,
        "--no-strict-checksum",
        help="Disable Luhn/Verhoeff checksum validation for cards and Aadhaar.",
    ),
) -> None:
    """Start the OpenAI-compatible PII Airlock reverse proxy."""
    proxy_app = create_app(
        upstream_url=upstream,
        ttl_seconds=ttl,
        strict_checksum=not no_strict_checksum,
    )
    console.print(
        f"[bold green]pii-airlock {__version__}[/bold green] listening on "
        f"http://{host}:{port} -> {upstream} (TTL={ttl}s)"
    )
    uvicorn.run(proxy_app, host=host, port=port, log_level="info")


@app.command()
def scan(
    text: Annotated[str | None, typer.Option("--text", help="Inline text to scan.")] = None,
    file: Annotated[
        Path | None, typer.Option("--file", help="Path to text file to scan.")
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable v1 JSON report.")
    ] = False,
) -> None:
    """Dry-run PII and secret scan without calling any upstream LLM."""
    if text is None and file is None:
        raise typer.BadParameter("Provide either --text or --file.")
    if file is not None:
        if not file.exists():
            raise typer.BadParameter(f"File not found: {file}")
        source_text = file.read_text(encoding="utf-8")
    else:
        source_text = text or ""

    t0 = time.perf_counter()
    matches = detect_entities(source_text)
    vault = SessionVault(session_id="scan")
    sanitized, count = vault.sanitize(source_text)
    vault.zeroize()
    duration_ms = (time.perf_counter() - t0) * 1000.0

    if json_output:
        report = build_report(
            metrics={
                "entities_found": count,
                "entity_types": sorted({m.entity_type for m in matches}),
                "sanitized_text": sanitized,
            },
            duration_ms=duration_ms,
        )
        typer.echo(json.dumps(report, indent=2))
        return

    table = Table(title=f"pii-airlock Scan ({count} entities, {duration_ms:.2f} ms)")
    table.add_column("Type", style="bold yellow")
    table.add_column("Span", style="dim")
    table.add_column("Redacted Preview", style="green")
    for m in matches:
        masked = m.value[:2] + "***" + m.value[-2:] if len(m.value) > 4 else "***"
        table.add_row(m.entity_type, f"{m.start}:{m.end}", masked)
    console.print(table)
    console.print(Panel(sanitized, title="Sanitized Payload", border_style="cyan"))
