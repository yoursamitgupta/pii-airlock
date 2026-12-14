# pii-airlock

**Reversible DPDP / GDPR Token Vault Proxy for OpenAI-compatible LLM APIs.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

`pii-airlock` is a local, zero-egress reverse proxy (`POST /v1/chat/completions`) that intercepts outbound LLM prompts in under 1 ms, replaces sensitive entities (PAN, Aadhaar, UPI IDs, Phone Numbers, Emails, SSNs, Credit Cards, AWS/OpenAI/GitHub secrets) with deterministic reversible placeholders (`[PAN_1]`, `[UPI_1]`), forwards the sanitized prompt upstream, and seamlessly re-hydrates the real values in both JSON and SSE streaming responses.

## 60-Second Quickstart

```bash
pip install pii-airlock
pii-airlock demo
```

Or run the reverse proxy locally:

```bash
pii-airlock serve --upstream https://api.openai.com/v1 --host 127.0.0.1 --port 8080 --ttl 300
```

Point any OpenAI SDK at `http://127.0.0.1:8080/v1`:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="sk-...")
```

Or run with Docker:

```bash
docker compose up --build
```

## Supported Entities & Validation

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

## Benchmarks

Measured locally with `python benchmarks/bench_latency.py` (200 iterations per profile, Python 3.12 on Apple Silicon):

| Payload Profile | Size (Bytes) | Entities | Sanitize Median (ms) | Re-hydrate Median (ms) | Total P95 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Small (~160 B, 5 entities) | 143 | 5 | 0.019 | 0.001 | 0.021 |
| Medium (~1.6 KB, 50 entities) | 1439 | 50 | 0.163 | 0.010 | 0.179 |
| Large (~8.0 KB, 250 entities) | 7199 | 250 | 0.790 | 0.044 | 0.875 |

## Governance & Security

- [Security Policy & Zero-Egress Guarantee](SECURITY.md)
- [Architecture & Sequence Diagram](ARCHITECTURE.md)
- [Launch Blog Draft](docs/LAUNCH_BLOG_DRAFT.md)
- [Apache License 2.0](LICENSE)
