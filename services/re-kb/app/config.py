"""RE Knowledge Base configuration via pydantic-settings."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # Service identity
    service_name: str = "re-kb"
    version: str = "1.0.0"

    # Server
    host: str = "0.0.0.0"
    port: int = 8422

    # Database (asyncpg)
    db_host: str = "bsim-postgres"
    db_port: int = 5432
    db_name: str = "bsim"
    db_user: str = "ben"
    db_password: str = ""

    # Embeddings
    embedding_model: str = "text-embedding-3-small"
    vector_dimension: int = 1536
    openai_api_key: str = ""

    # Obsidian vault
    vault_path: str = "/vault"
    vault_sync_interval: int = 30  # seconds between vault scans

    # Search tuning
    search_alpha: float = 0.3  # 0 = pure semantic, 1 = pure FTS

    # Logging
    log_level: str = "INFO"

    @property
    def database_url(self) -> str:
        return (
            f"postgresql://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )


settings = Settings()
