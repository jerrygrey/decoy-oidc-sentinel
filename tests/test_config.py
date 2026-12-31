"""Tests for application settings."""

import pytest
from pydantic import ValidationError

from decoy_sentinel.config import Settings

NAMES: list[str] = ["TARPIT_BASE_DELAY_MS", "MAX_TARPIT_DELAY_MS", "ALERT_WEBHOOK_URL"]


@pytest.mark.parametrize("is_empty", [True, False])
def test_defaults(monkeypatch: pytest.MonkeyPatch, *, is_empty: bool) -> None:
    """Unset and empty variables both select the defaults."""
    for name in NAMES:
        if is_empty:
            monkeypatch.setenv(name, "")
        else:
            monkeypatch.delenv(name, raising=False)

    settings = Settings()

    assert settings.tarpit_base_delay_ms == 500
    assert settings.max_tarpit_delay_ms == 30_000
    assert settings.alert_webhook_url is None


def test_values_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every setting can be overridden."""
    monkeypatch.setenv("TARPIT_BASE_DELAY_MS", "10")
    monkeypatch.setenv("MAX_TARPIT_DELAY_MS", "20")
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://hooks.example/abc")

    settings = Settings()

    assert settings.tarpit_base_delay_ms == 10
    assert settings.max_tarpit_delay_ms == 20
    assert str(settings.alert_webhook_url) == "https://hooks.example/abc"


def test_negative_delay_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Delays cannot be negative."""
    monkeypatch.setenv("TARPIT_BASE_DELAY_MS", "-1")

    with pytest.raises(ValidationError):
        Settings()


def test_invalid_webhook_url_is_not_echoed(monkeypatch: pytest.MonkeyPatch) -> None:
    """A mistyped webhook URL does not appear in the startup error."""
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "hooks.example/secret-token")

    with pytest.raises(ValidationError) as error:
        Settings()

    assert "secret-token" not in str(error.value)
