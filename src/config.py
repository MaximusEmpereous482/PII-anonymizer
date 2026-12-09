from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "anonymizer"
    debug: bool = False
    database_url: str = "postgresql+asyncpg://anonym:anonym@localhost:5432/anonymizer"
    redis_url: str = "redis://localhost:6379/0"
    rabbitmq_url: str = "amqp://guest:guest@localhost:5672/"
    cache_ttl: int = 3600
    api_key: str = "dev-key"
    grpc_port: int = 50051


settings = Settings()
