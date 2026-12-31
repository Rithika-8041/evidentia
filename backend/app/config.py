"""Application settings. Everything is overridable through environment variables or backend/.env."""
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BACKEND_DIR / ".env", env_prefix="EVIDENTIA_", extra="ignore",
                                      protected_namespaces=())

    database_url: str = "postgresql+psycopg://evidentia:evidentia@localhost:5432/evidentia"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # Upload limits
    max_upload_mb: int = 25
    max_rows: int = 50_000
    max_field_length: int = 512

    # Sign-in: "password" (default) or "disabled" (automated tests only). "token" is an older name for "password".
    # Optional tokens for scripts: "name:role:token" triples separated by commas. Roles: viewer, analyst, admin.
    auth_mode: str = "password"
    cookie_secure: bool = False  # set to true once the site runs on HTTPS
    # Needed to create the first account. Required on a public site, where anyone could otherwise claim it.
    setup_code: str = ""
    auth_tokens: str = ""

    # Machine learning
    model_dir: Path = BACKEND_DIR / "model_store"

    # Optional language model: none | openai_compatible | transformers
    llm_provider: str = "none"
    llm_base_url: str = "http://localhost:11434/v1"  # Ollama's OpenAI-compatible endpoint
    llm_model: str = ""
    llm_api_key: str = ""
    llm_adapter_path: str = ""  # PEFT/LoRA adapter directory for the transformers provider
    llm_timeout_seconds: int = 60

    @field_validator("database_url")
    @classmethod
    def use_psycopg(cls, url: str) -> str:
        """Hosting providers hand out postgres:// or postgresql:// addresses; SQLAlchemy needs the driver name."""
        for prefix in ("postgres://", "postgresql://"):
            if url.startswith(prefix):
                return "postgresql+psycopg://" + url[len(prefix):]
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()
