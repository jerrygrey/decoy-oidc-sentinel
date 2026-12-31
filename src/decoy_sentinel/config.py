"""Application settings."""

from pydantic import HttpUrl, NonNegativeInt
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Settings read from environment variables of the same name."""

    model_config = SettingsConfigDict(env_ignore_empty=True, hide_input_in_errors=True)

    tarpit_base_delay_ms: NonNegativeInt = 500
    max_tarpit_delay_ms: NonNegativeInt = 30_000
    alert_webhook_url: HttpUrl | None = None
