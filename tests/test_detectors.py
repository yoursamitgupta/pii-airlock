"""Unit tests for deterministic PII and secret detectors."""

from __future__ import annotations

from pii_airlock.detectors import detect_entities, is_valid_luhn, is_valid_verhoeff


def test_detect_indian_pii_and_upi_disambiguation() -> None:
    text = (
        "Customer PAN ABCPK1234F, Aadhaar 4991 1866 5246, "
        "UPI rahul@okicici, Phone +91 9876543210, Email rahul@company.co.in"
    )
    matches = detect_entities(text)
    by_type = {m.entity_type: m.value for m in matches}
    assert by_type["PAN"] == "ABCPK1234F"
    assert by_type["AADHAAR"] == "4991 1866 5246"
    assert by_type["UPI"] == "rahul@okicici"
    assert by_type["PHONE"] == "+91 9876543210"
    assert by_type["EMAIL"] == "rahul@company.co.in"


def test_verhoeff_rejects_invalid_aadhaar() -> None:
    assert is_valid_verhoeff("4991 1866 5246") is True
    assert is_valid_verhoeff("4991 1866 5247") is False
    # Invalid checksum should not be flagged when strict_checksum=True
    assert detect_entities("Order ID 4991 1866 5247") == []


def test_luhn_validates_credit_cards() -> None:
    assert is_valid_luhn("4532 0151 1283 0366") is True
    assert is_valid_luhn("4532 0151 1283 0367") is False
    matches = detect_entities("Card: 4532 0151 1283 0366")
    assert [(m.entity_type, m.value) for m in matches] == [("CARD", "4532 0151 1283 0366")]


def test_detect_secrets_and_ssn() -> None:
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    openai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"
    ghp = "ghp_" + "A" * 36
    ssn = "123-45-6789"
    text = f"aws={aws} openai={openai} ghp={ghp} ssn={ssn}"
    matches = detect_entities(text)
    types = [m.entity_type for m in matches]
    assert types == ["AWS_KEY", "OPENAI_KEY", "GITHUB_TOKEN", "SSN"]
