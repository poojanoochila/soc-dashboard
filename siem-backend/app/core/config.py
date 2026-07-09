from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # MongoDB
    mongo_url: str = "mongodb://siem_admin:siem_password@mongo:27017/siem_db?authSource=admin"
    mongo_db_name: str = "siem_db"

    # Redis
    redis_url: str = "redis://redis:6379/0"

    # VirusTotal
    virustotal_api_key: str = ""

    # App
    app_secret_key: str = "insecure-dev-key-change-in-prod"
    app_env: str = "development"
    log_level: str = "INFO"

    # Celery
    celery_broker_url: str = "redis://redis:6379/0"
    celery_result_backend: str = "redis://redis:6379/1"

    # Auth
    access_token_expire_minutes: int = 60
    algorithm: str = "HS256"
    admin_username: str = "admin"
    admin_password: str = "siem_admin_password"

    # CICIDS
    cicids_data_path: str = "/app/data/cicids"

    # Rate limiting
    vt_requests_per_minute: int = 4

    class Config:
        env_file = ".env"


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
