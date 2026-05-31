from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    app_secret: str = "change-this-secret-in-production"
    cors_origins: str = "http://localhost:5173"
    access_token_expire_minutes: int = 60
    sqlite_db_path: str = "/app/data/kryptonite.db"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()
