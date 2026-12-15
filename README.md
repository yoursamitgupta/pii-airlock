# pii-airlock

**Reversible DPDP / GDPR token vault proxy for OpenAI-compatible LLM APIs.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

---

## The Problem

Product wants an LLM summarizing customer support tickets and KYC workflows by Friday. InfoSec just saw raw PAN numbers, Aadhaar digits, UPI handles, credit cards, and AWS keys flying straight to a third-party API—and politely shut the launch down.

Simple one-way redaction (`[REDACTED]`) breaks the model's reasoning: if every identifier becomes `[REDACTED]`, the LLM can't tell which account belongs to which customer, and your downstream app gets back useless placeholders instead of actionable replies.

## The Solution

`pii-airlock` sits on `127.0.0.1` as a zero-egress, OpenAI-compatible reverse proxy (`POST /v1/chat/completions`). In **under 1 ms**, it:
1. Intercepts outbound prompts and swaps sensitive entities for deterministic, coreference-preserving placeholders (`[PAN_1]`, `[AADHAAR_1]`, `[UPI_1]`).
2. Forwards only the sanitized payload upstream—so the LLM reasons cleanly without ever seeing raw PII.
3. Re-hydrates real values seamlessly in both **JSON** and **SSE streaming** responses.
4. Overwrites the ephemeral in-memory vault with `0x00` bytes (`bytearray` zeroization) as soon as the session ends.

Change one line (`base_url`) in your OpenAI SDK. Keep both InfoSec and your product team happy.

---

## Real Measured Benchmarks

Measured locally with `python benchmarks/bench_latency.py` (200 iterations per profile, Python 3.12 on Apple Silicon):

| Payload Profile | Size (Bytes) | Entities | Sanitize Median (ms) | Re-hydrate Median (ms) | Total P95 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Small (~160 B, 5 entities) | 143 | 5 | 0.019 | 0.001 | 0.021 |
| Medium (~1.6 KB, 50 entities) | 1,439 | 50 | 0.163 | 0.010 | 0.179 |
| Large (~8.0 KB, 250 entities) | 7,199 | 250 | 0.790 | 0.044 | 0.875 |

Pure deterministic detection (regex + Verhoeff + Luhn)—no GPU, no ML model cold start, and sub-millisecond overhead even on 250-entity payloads.

---

## 60-Second Quickstart

Run the self-contained local demo (zero API keys, zero network calls):

```bash
pip install pii-airlock
pii-airlock demo
```

Start the local reverse proxy in front of any OpenAI-compatible upstream (OpenAI, Ollama, vLLM, LiteLLM):

```bash
pii-airlock serve --upstream https://api.openai.com/v1 --host 127.0.0.1 --port 8080 --ttl 300
```

Point your existing OpenAI SDK at the airlock:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="sk-...")
```

Or run a quick dry-run PII scan on text or a file without calling any LLM:

```bash
pii-airlock scan --text "Refund UPI rajesh.k@okicici for PAN ABCPK1234F"
pii-airlock scan --file ./sample_ticket.txt --json
```

Or boot it with Docker:

```bash
docker compose up --build
```

---

## Supported Entities & Deterministic Validation

| Entity | Placeholder | Validation |
| :--- | :--- | :--- |
| Indian PAN | `[PAN_1]` | Format + holder-type code |
| Indian Aadhaar | `[AADHAAR_1]` | 12-digit + **Verhoeff checksum** |
| UPI ID | `[UPI_1]` | Known Indian bank/PSP handles (checked before Email) |
| Phone Numbers | `[PHONE_1]` | Indian `+91` / 10-digit mobile & international |
| Email Addresses | `[EMAIL_1]` | RFC-style email pattern |
| US SSN | `[SSN_1]` | Area/group/serial rules |
| Payment Cards | `[CARD_1]` | 13–19 digits + **Luhn checksum** |
| AWS / OpenAI / GitHub Keys | `[AWS_KEY_1]`, `[OPENAI_KEY_1]`, `[GITHUB_TOKEN_1]` | Prefix + token length |

*(Pass `--no-strict-checksum` to `pii-airlock serve` if you need to test synthetic non-checksummed card/Aadhaar fixtures.)*

---

## How It Works

```text
App / SDK (Raw PII) ──▶ pii-airlock (127.0.0.1) ──▶ Sanitized [PAN_1], [UPI_1] ──▶ Upstream LLM
                             │                                                          │
                             ▼ (Ephemeral Vault + 0x00 Zeroization)                     │
App / SDK (Real Data) ◀── JSON / SSE Streaming Re-hydrator ◀────────────────────────────┘
```

- **Streaming-safe:** `StreamingRehydrator` uses minimal suffix buffering so split placeholder tokens across SSE chunks never leak raw `[PAN_1]` strings to the caller.
- **Zero persistence:** Mappings live strictly in ephemeral per-session memory with TTL expiry and explicit `0x00` byte zeroization in `finally:` blocks—even if the upstream returns `4xx`/`5xx`.
- **Observability headers:** Responses include `X-Airlock-Intercept-Ms` and `X-Airlock-Entities-Masked` so you can monitor overhead in production.

---

## Governance & Security

- [ARCHITECTURE.md](ARCHITECTURE.md) — Sequence diagram, deterministic boundaries, and failure-mode fallbacks
- [SECURITY.md](SECURITY.md) — Threat model, memory zeroization, and vulnerability disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local development and contribution guidelines
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [docs/LAUNCH_BLOG_DRAFT.md](docs/LAUNCH_BLOG_DRAFT.md) — Engineering deep dive
- [LICENSE](LICENSE) — Apache License 2.0
