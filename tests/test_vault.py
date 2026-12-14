"""Unit tests for EphemeralVaultStore, SessionVault, and StreamingRehydrator."""

from __future__ import annotations

import time

from pii_airlock.vault import EphemeralVaultStore, SessionVault, StreamingRehydrator


def test_session_vault_deterministic_and_zeroize() -> None:
    vault = SessionVault(session_id="s1")
    sanitized, count = vault.sanitize("PAN ABCPK1234F again ABCPK1234F and email a@b.com")
    assert count == 3
    assert sanitized == "PAN [PAN_1] again [PAN_1] and email [EMAIL_1]"
    assert vault.rehydrate("Confirmed [PAN_1] and [EMAIL_1]") == "Confirmed ABCPK1234F and a@b.com"

    vault.zeroize()
    assert vault.entity_count == 0
    assert vault.rehydrate("[PAN_1]") == "[PAN_1]"


def test_streaming_rehydrator_handles_split_placeholders() -> None:
    vault = SessionVault(session_id="stream")
    vault.sanitize("PAN ABCPK1234F")
    rehydrator = StreamingRehydrator(vault)

    out1 = rehydrator.feed("Verified [PA")
    out2 = rehydrator.feed("N_1] for user")
    out3 = rehydrator.flush()

    assert out1 + out2 + out3 == "Verified ABCPK1234F for user"


def test_ephemeral_vault_ttl_expiration() -> None:
    store = EphemeralVaultStore(ttl_seconds=0.05)
    vault = store.get_session("short-lived")
    vault.sanitize("Email user@example.com")
    assert store.stats()["active_sessions"] == 1

    time.sleep(0.08)
    swept = store.sweep_expired()
    assert swept == 1
    assert store.stats()["active_sessions"] == 0
    assert store.stats()["zeroized_sessions"] == 1
