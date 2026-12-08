"""
core/config.py — Central config with multi-LLM provider support
"""
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # ── LLM Provider ──────────────────────────────────
    llm_provider: str = "groq"          # groq | gemini | sarvam | anthropic

    # Groq
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"

    # Gemini
    gemini_api_key: str = ""
    gemini_model: str = "gemini-1.5-flash"

    # Sarvam AI
    sarvam_api_key: str = ""
    sarvam_model: str = "sarvam-m"

    # Anthropic (fallback)
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-20250514"

    # ── App ───────────────────────────────────────────
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    log_level: str = "INFO"

    # ── FAISS ─────────────────────────────────────────
    faiss_index_path: str = "data/faiss_store/index.bin"
    faiss_metadata_path: str = "data/faiss_store/metadata.json"
    faiss_similarity_threshold: float = 0.92

    # ── Scoring weights ───────────────────────────────
    weight_text: float = 0.4
    weight_url: float = 0.3
    weight_metadata: float = 0.2
    weight_attachment: float = 0.1

    # ── Thresholds ────────────────────────────────────
    threshold_phishing: float = 0.70
    threshold_safe: float = 0.35

    # ── Models ────────────────────────────────────────
    text_agent_model: str = "distilbert-base-uncased"
    embedding_model: str = "all-MiniLM-L6-v2"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
