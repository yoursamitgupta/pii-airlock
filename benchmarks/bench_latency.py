"""Reproducible latency benchmark for pii-airlock."""

from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

from pii_airlock.telemetry import build_report
from pii_airlock.vault import SessionVault

SAMPLE_SMALL = (
    "Verify KYC for Rajesh Kumar: PAN ABCPK1234F, Aadhaar 4991 1866 5246, "
    "UPI rajesh.k@okicici, Phone +91 9876543210, Email rajesh.kumar@example.in."
)
SAMPLE_MEDIUM = "\n".join([SAMPLE_SMALL] * 10)
SAMPLE_LARGE = "\n".join([SAMPLE_SMALL] * 50)


def bench_payload(label: str, text: str, iterations: int = 200) -> dict[str, float | int | str]:
    sanitize_times: list[float] = []
    rehydrate_times: list[float] = []
    masked = 0

    for i in range(iterations):
        vault = SessionVault(session_id=f"bench-{i}")
        t0 = time.perf_counter()
        sanitized, count = vault.sanitize(text)
        t1 = time.perf_counter()
        _ = vault.rehydrate(sanitized)
        t2 = time.perf_counter()
        vault.zeroize()

        masked = count
        sanitize_times.append((t1 - t0) * 1000.0)
        rehydrate_times.append((t2 - t1) * 1000.0)

    total_times = [s + r for s, r in zip(sanitize_times, rehydrate_times, strict=True)]
    total_sorted = sorted(total_times)
    p95_idx = int(0.95 * len(total_sorted)) - 1

    return {
        "profile": label,
        "bytes": len(text.encode("utf-8")),
        "entities": masked,
        "sanitize_median_ms": round(statistics.median(sanitize_times), 3),
        "rehydrate_median_ms": round(statistics.median(rehydrate_times), 3),
        "total_p95_ms": round(total_sorted[p95_idx], 3),
    }


def main() -> None:
    t0 = time.perf_counter()
    results = [
        bench_payload("Small (~160 B, 5 entities)", SAMPLE_SMALL),
        bench_payload("Medium (~1.6 KB, 50 entities)", SAMPLE_MEDIUM),
        bench_payload("Large (~8.0 KB, 250 entities)", SAMPLE_LARGE),
    ]
    duration_ms = (time.perf_counter() - t0) * 1000.0

    md_lines = [
        "| Payload Profile | Size (Bytes) | Entities | Sanitize Median (ms) | "
        "Re-hydrate Median (ms) | Total P95 (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        md_lines.append(
            f"| {r['profile']} | {r['bytes']} | {r['entities']} | "
            f"{r['sanitize_median_ms']:.3f} | {r['rehydrate_median_ms']:.3f} | "
            f"{r['total_p95_ms']:.3f} |"
        )
    markdown_table = "\n".join(md_lines)
    print(markdown_table)

    out_path = Path(__file__).parent / "results.json"
    out_path.write_text(
        json.dumps(build_report({"benchmarks": results}, duration_ms=duration_ms), indent=2),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
