from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Конфигурация приложения, загружаемая из переменных окружения.

    Атрибуты:
        USER_LOGIN: логин пользователя базы данных.
        USER_PASS: пароль пользователя базы данных.
    """

    USER_LOGIN: str
    USER_PASS: str
    model_config = SettingsConfigDict(
        env_file="static/.env", env_file_encoding="utf-8")


settings = Settings()
