# Security Policy & Zero-Egress Guarantee

## Zero-Egress Guarantee

`pii-airlock` is engineered for **zero-egress, local-first operation**:

- **No Telemetry or Analytics:** `pii-airlock` never phones home, never collects usage metrics, and never sends prompts or metadata to any third-party analytics endpoint.
- **Strict Upstream Boundary:** The only outbound network traffic is the sanitized `POST /v1/chat/completions` payload explicitly routed to the `--upstream` URL you configure (which can be a local Ollama instance).
- **Ephemeral Secret Zeroization:** Raw PII and API secrets are stored exclusively in per-session mutable `bytearray` buffers inside `EphemeralVaultStore`. When a single-request session completes—or when a multi-turn session's TTL expires—every secret buffer is overwritten in-place with `0x00` bytes before reference release.
- **No Disk Persistence of PII:** `pii-airlock` does not write prompts, tokens, or vault mappings to disk, logs, or SQLite files.

## Threat Model

| Threat Vector | Mitigation |
| :--- | :--- |
| Raw PII leaked to LLM provider logs | Deterministic regex + Verhoeff/Luhn checksum detection replaces entities with `[TYPE_N]` placeholders before upstream dispatch. |
| Residual secrets in process memory | Ephemeral per-request vaults are zeroized in `finally:` blocks; multi-turn session vaults are swept on TTL expiry. |
| Split placeholder leakage in SSE streams | `StreamingRehydrator` buffers only incomplete `[...` suffixes (<=32 chars) across chunk boundaries. |
| Accidental false positives on 12–16 digit IDs | Aadhaar (Verhoeff) and Payment Cards (Luhn) require valid checksums by default. |

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Email security reports privately to **32707843+yoursamitgupta@users.noreply.github.com** (or use GitHub Private Vulnerability Reporting) with:
- A minimal reproduction payload (without real customer PII)
- Expected vs. observed behavior
- Affected version (`pii-airlock --version`)

We acknowledge reports within 48 hours and target a patched release within 7 days for confirmed high-severity issues.
