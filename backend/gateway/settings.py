from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from gateway.protocol import GatewayError


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GATEWAY_", env_file=".env", extra="ignore")
    database_url: str = "postgresql+psycopg://gateway:gateway@127.0.0.1:55432/gateway"
    public_origin: str = "http://localhost:5173"
    csrf_secret: str = Field(min_length=32)
    pseudonym_secret: str = Field(min_length=32)
    identity_secret: str = Field(min_length=32)
    identity_secret_ref: str = "identity-default"
    pseudonym_key_ref: str = "pseudonym-default"
    provider_secret: str = ""
    provider_secret_ref: str = "provider-default"
    provider_allowed_hosts: str = "api.openai.com"
    provider_base_url: str = Field(default="https://api.openai.com/v1", min_length=1, max_length=2048)
    provider_label: str = Field(default="OpenAI", min_length=1, max_length=128)
    provider_model: str = Field(default="gpt-4o-mini", min_length=1, max_length=128)
    demo_mode: bool = False
    detector_workers: int = 2
    detector_queue_size: int = 6
    detector_timeout_seconds: float = 5
    detector_queue_timeout_seconds: float = 5
    max_request_bytes: int = 262144
    trusted_proxy_cidrs: str = ""
    experimental_privacy_filter: bool = False
    opf_checkpoint_path: str = ""
    opf_device: str = "cpu"
    opf_decode_mode: str = "viterbi"

    def resolve_identity_secret(self, ref: str) -> str:
        if ref != self.identity_secret_ref or not self.identity_secret:
            raise GatewayError(503, "identity_secret_unavailable")
        return self.identity_secret

    def resolve_pseudonym_secret(self, ref: str) -> bytes:
        if ref != self.pseudonym_key_ref or not self.pseudonym_secret:
            raise GatewayError(503, "pseudonym_secret_unavailable")
        return self.pseudonym_secret.encode()
