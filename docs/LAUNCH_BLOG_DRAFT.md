# Why Your Enterprise LLM Rollout Is Blocked (and How a <1ms Reversible Token Vault Fixes It)

## The Real Production Bottleneck

Across India (under the **Digital Personal Data Protection Act, 2023**) and Europe (**GDPR**), engineering teams are hitting the same wall: product teams want to ship LLM-powered customer support, KYC triage, and financial workflows, while InfoSec blocks every external API call because prompts contain PAN numbers, Aadhaar IDs, UPI handles, phone numbers, and API keys.

## Why Existing Approaches Fail

1. **One-way redaction (`[REDACTED]`):** Replacing every sensitive value with a static `[REDACTED]` string destroys coreference and reasoning. Ask an LLM to *"Compare `[REDACTED]` and `[REDACTED]` and refund `[REDACTED]`"* and the model hallucinates or asks for clarification.
2. **Cloud-hosted PII gateways:** Sending raw PII to a *second* third-party SaaS gateway just to strip PII before calling OpenAI does not satisfy strict zero-egress InfoSec reviews.
3. **Heavyweight NLP pipelines in the hot path:** Running transformer NER models on every prompt adds 80–300 ms of latency and requires GPU memory.

## The Deterministic Architecture: `pii-airlock`

`pii-airlock` is an Apache-2.0, 100% local OpenAI-compatible reverse proxy (`POST /v1/chat/completions`) built on FastAPI, `httpx`, and an ephemeral in-memory `bytearray` vault:

1. **Deterministic Detection + Checksums (`<1 ms`):** Regex rules paired with **Verhoeff** (for Aadhaar) and **Luhn** (for payment cards) prevent false positives on arbitrary order IDs while catching PAN, UPI IDs, Indian/international phones, emails, SSNs, and AWS/OpenAI/GitHub keys.
2. **Reversible Coreference Placeholders:** Repeated values in a session map deterministically (`[PAN_1]`, `[UPI_1]`), so the upstream LLM reasons accurately without ever seeing raw PII.
3. **Streaming SSE Re-Hydration:** `StreamingRehydrator` buffers only incomplete `[...` suffixes across SSE chunk boundaries, restoring real values in real time.
4. **In-Place Memory Zeroization:** Per-request vaults overwrite secret `bytearray` buffers with `0x00` in a `finally:` block immediately after the response returns.

## Measured Benchmark Numbers

Running `benchmarks/bench_latency.py` (200 iterations per profile, Python 3.12):

| Payload Profile | Size (Bytes) | Entities | Sanitize Median (ms) | Re-hydrate Median (ms) | Total P95 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Small (~160 B, 5 entities) | 143 | 5 | 0.019 | 0.001 | 0.021 |
| Medium (~1.6 KB, 50 entities) | 1439 | 50 | 0.163 | 0.010 | 0.179 |
| Large (~8.0 KB, 250 entities) | 7199 | 250 | 0.790 | 0.044 | 0.875 |

## 60-Second Copy-Paste Quickstart

```bash
pip install pii-airlock
pii-airlock demo
```

You will see a live side-by-side terminal table comparing the **Original Prompt**, the **Sanitized Payload Sent Upstream**, and the **Re-Hydrated Response Returned to Your App**—with exact millisecond latency and zeroized vault confirmation.
