"""Application configuration for GuardAgent AI."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass
class Settings:
    db_path: str = os.getenv("GUARDAGENT_DB_PATH", str(BASE_DIR / "guardagent.db"))
    strict_mode: bool = os.getenv("GUARDAGENT_STRICT_MODE", "true").lower() == "true"
    risk_block_threshold: int = int(os.getenv("GUARDAGENT_RISK_BLOCK_THRESHOLD", "65"))
    risk_warn_threshold: int = int(os.getenv("GUARDAGENT_RISK_WARN_THRESHOLD", "30"))
    llm_provider: str = os.getenv("GUARDAGENT_LLM_PROVIDER", "none").lower()
    llm_api_key: str = os.getenv("GUARDAGENT_LLM_API_KEY", "")
    llm_model: str = os.getenv("GUARDAGENT_LLM_MODEL", "")


settings = Settings()
