"""Shared v1 telemetry & report envelope for the developer-tools suite."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pii_airlock import __version__


def build_report(
    metrics: dict[str, Any],
    *,
    duration_ms: float,
    status: str = "ok",
    tool: str = "pii-airlock",
    version: str = __version__,
) -> dict[str, Any]:
    """Build a standardized v1 JSON report envelope."""
    return {
        "schema_version": "1.0",
        "tool": tool,
        "version": version,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "duration_ms": round(duration_ms, 3),
        "status": status,
        "metrics": metrics,
    }
