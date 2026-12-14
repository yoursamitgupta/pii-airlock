"""Ephemeral in-memory token vault with TTL zeroization and streaming re-hydration."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

from pii_airlock.detectors import detect_entities

_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_\d+\]")


def _zeroize_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in place with null bytes before releasing."""
    for i in range(len(buf)):
        buf[i] = 0
    buf.clear()


@dataclass
class SessionVault:
    """Per-session bidirectional mapping between raw PII and reversible placeholders."""

    session_id: str
    created_at: float = field(default_factory=time.monotonic)
    last_accessed: float = field(default_factory=time.monotonic)
    _counters: dict[str, int] = field(default_factory=dict)
    _value_to_token: dict[str, str] = field(default_factory=dict)
    _token_to_bytes: dict[str, bytearray] = field(default_factory=dict)

    def get_or_create_token(self, entity_type: str, value: str) -> str:
        """Return a deterministic placeholder like [PAN_1] for the given value."""
        self.last_accessed = time.monotonic()
        existing = self._value_to_token.get(value)
        if existing is not None:
            return existing

        next_idx = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = next_idx
        token = f"[{entity_type}_{next_idx}]"
        self._value_to_token[value] = token
        self._token_to_bytes[token] = bytearray(value.encode("utf-8"))
        return token

    def sanitize(self, text: str, *, strict_checksum: bool = True) -> tuple[str, int]:
        """Replace detected entities in text with reversible placeholders."""
        matches = detect_entities(text, strict_checksum=strict_checksum)
        if not matches:
            self.last_accessed = time.monotonic()
            return text, 0

        parts: list[str] = []
        cursor = 0
        for match in matches:
            parts.append(text[cursor : match.start])
            parts.append(self.get_or_create_token(match.entity_type, match.value))
            cursor = match.end
        parts.append(text[cursor:])
        return "".join(parts), len(matches)

    def rehydrate(self, text: str) -> str:
        """Restore placeholders in text back to their original values."""
        self.last_accessed = time.monotonic()
        if not text or not self._token_to_bytes:
            return text

        def _replace(m: re.Match[str]) -> str:
            raw_bytes = self._token_to_bytes.get(m.group(0))
            if raw_bytes is None:
                return m.group(0)
            return raw_bytes.decode("utf-8")

        return _PLACEHOLDER_RE.sub(_replace, text)

    def zeroize(self) -> None:
        """Zeroize all stored secret bytearrays and clear mappings."""
        for buf in self._token_to_bytes.values():
            _zeroize_bytearray(buf)
        self._token_to_bytes.clear()
        self._value_to_token.clear()
        self._counters.clear()

    @property
    def entity_count(self) -> int:
        return len(self._token_to_bytes)


class StreamingRehydrator:
    """Incrementally re-hydrates SSE text chunks even when placeholders span chunk boundaries."""

    def __init__(self, vault: SessionVault) -> None:
        self._vault = vault
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        """Process an incoming text chunk and emit safe re-hydrated text."""
        if not chunk:
            return ""
        combined = self._buffer + chunk
        self._buffer = ""

        # Hold back only an incomplete trailing '[' sequence that could be a placeholder
        last_open = combined.rfind("[")
        if last_open != -1:
            tail = combined[last_open:]
            if "]" not in tail and len(tail) <= 32:
                self._buffer = tail
                combined = combined[:last_open]

        return self._vault.rehydrate(combined)

    def flush(self) -> str:
        """Flush and re-hydrate any remaining buffered characters at end-of-stream."""
        if not self._buffer:
            return ""
        remaining = self._buffer
        self._buffer = ""
        return self._vault.rehydrate(remaining)


class EphemeralVaultStore:
    """Thread-safe ephemeral store of SessionVaults with automatic TTL zeroization."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionVault] = {}
        self._zeroized_count = 0

    def get_session(self, session_id: str) -> SessionVault:
        """Get or create a SessionVault, sweeping expired sessions first."""
        with self._lock:
            self._sweep_expired_locked()
            vault = self._sessions.get(session_id)
            if vault is None:
                vault = SessionVault(session_id=session_id)
                self._sessions[session_id] = vault
            return vault

    def drop_session(self, session_id: str) -> bool:
        """Zeroize and remove a session immediately."""
        with self._lock:
            vault = self._sessions.pop(session_id, None)
            if vault is None:
                return False
            vault.zeroize()
            self._zeroized_count += 1
            return True

    def sweep_expired(self) -> int:
        """Zeroize and remove all sessions exceeding TTL."""
        with self._lock:
            return self._sweep_expired_locked()

    def _sweep_expired_locked(self) -> int:
        now = time.monotonic()
        expired_ids = [
            sid
            for sid, vault in self._sessions.items()
            if (now - vault.last_accessed) >= self._ttl_seconds
        ]
        for sid in expired_ids:
            vault = self._sessions.pop(sid)
            vault.zeroize()
            self._zeroized_count += 1
        return len(expired_ids)

    def stats(self) -> dict[str, int | float]:
        """Return non-sensitive operational metrics."""
        with self._lock:
            self._sweep_expired_locked()
            return {
                "active_sessions": len(self._sessions),
                "zeroized_sessions": self._zeroized_count,
                "ttl_seconds": self._ttl_seconds,
            }
