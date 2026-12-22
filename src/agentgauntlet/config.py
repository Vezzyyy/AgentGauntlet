"""Configuration defaults for AgentGauntlet."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class GauntletConfig(BaseModel):
    """Runtime settings for target execution, LLM backends, and storage."""

    backend: str = Field(default_factory=lambda: os.getenv("AGENTGAUNTLET_BACKEND", "sim"))
    model: str = Field(default_factory=lambda: os.getenv("AGENTGAUNTLET_MODEL", ""))
    openai_api_key: str = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    openai_base_url: str = Field(
        default_factory=lambda: os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    )
    groq_api_key: str = Field(default_factory=lambda: os.getenv("GROQ_API_KEY", ""))
    gemini_api_key: str = Field(default_factory=lambda: os.getenv("GEMINI_API_KEY", ""))
    ollama_base_url: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    )
    max_steps: int = 8
    max_concurrency: int = 10
    db_path: Path = Field(
        default_factory=lambda: Path(os.getenv("AGENTGAUNTLET_DB", "agentgauntlet.db"))
    )
    firewall_enabled: bool = False
