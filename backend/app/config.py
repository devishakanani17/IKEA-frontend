from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    database_url: str = "postgresql+psycopg://acms_app:acms_app@localhost:5432/shaily_acms"
    secret_key: str
    csrf_secret: str
    access_token_minutes: int = 30
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    bootstrap_admin_user_id: str = ""
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""
    bootstrap_admin_name: str = "Initial Super Admin"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_starttls: bool = True
    otp_ttl_minutes: int = 10

settings = Settings()
