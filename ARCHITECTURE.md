# Architecture — `pii-airlock`

## Overview

`pii-airlock` is an OpenAI-compatible local reverse proxy that intercepts outbound LLM chat completion requests, replaces sensitive entities with deterministic reversible placeholders, forwards the sanitized payload upstream, and re-hydrates real values in both JSON and SSE streaming responses.

## System Flow

```mermaid
sequenceDiagram
    autonumber
    participant App as Downstream App / SDK
    participant Proxy as pii-airlock (FastAPI)
    participant Vault as EphemeralVaultStore
    participant LLM as Upstream LLM (OpenAI / Ollama)

    App->>Proxy: POST /v1/chat/completions (Raw PII)
    Proxy->>Vault: sanitize(messages) [<5ms]
    Vault-->>Proxy: Sanitized messages + [PAN_1], [UPI_1]
    Proxy->>LLM: Forward sanitized payload (Zero raw PII)
    LLM-->>Proxy: Response referencing [PAN_1], [UPI_1]
    Proxy->>Vault: rehydrate(response / SSE chunks)
    Vault-->>Proxy: Re-hydrated response
    Proxy->>Vault: zeroize(session) [0x00 overwrite]
    Proxy-->>App: Full accurate response + latency headers
```

## Deterministic vs. Probabilistic Boundaries

| Component | Boundary | Rationale |
| :--- | :--- | :--- |
| **Entity Detection** (`detectors.py`) | **100% Deterministic** (Regex + Verhoeff + Luhn) | Sub-millisecond latency (`<1ms` typical), zero GPU/ML model dependency, predictable InfoSec auditability. |
| **Tokenization & Zeroization** (`vault.py`) | **100% Deterministic** (Per-session counter + `bytearray` zeroization) | Preserves entity coreference (`[PAN_1]` stays `[PAN_1]` across turns) and guarantees deterministic memory cleanup. |
| **Upstream Reasoning** | **Probabilistic** (External or Local LLM) | LLM reasons over semantic placeholders (`[PAN_1]`, `[UPI_1]`) without ever seeing raw values. |

## Latency Budget

- **Target Interception Overhead (Sanitize + Re-hydrate):** `< 5.0 ms` per request for typical prompts (1–4 KB).
- **SSE Streaming Overhead:** `< 0.1 ms` per chunk via `StreamingRehydrator` minimal suffix buffering.

## Failure-Mode Fallbacks

- **Malformed JSON Request:** Returns HTTP `400` immediately without contacting upstream.
- **Upstream HTTP Error (4xx/5xx):** Propagates upstream status/payload while still zeroizing ephemeral session vault in `finally:`.
- **Unknown Placeholder in Upstream Output:** Left untouched (no crash, no partial corruption).
