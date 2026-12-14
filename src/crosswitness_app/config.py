"""Settings from environment variables (all optional)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    database_url: str
    api_token: str | None
    repo_root: Path | None
    max_upload_bytes: int


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("CW_DATA_DIR", Path.cwd() / "cw-data")).resolve()
    url = os.environ.get("DATABASE_URL") or f"sqlite:///{(data_dir / 'crosswitness.db').as_posix()}"
    if url.startswith("postgres://"):  # Heroku-style URL
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    root = os.environ.get("CW_REPO_ROOT")
    if root:
        repo_root = Path(root).resolve()
    else:  # a source checkout: src/crosswitness_app -> repo root
        guess = Path(__file__).resolve().parents[2]
        repo_root = guess if (guess / "docs" / "runbooks").is_dir() else None
    return Settings(
        data_dir=data_dir,
        database_url=url,
        api_token=os.environ.get("CW_API_TOKEN") or None,
        repo_root=repo_root,
        max_upload_bytes=int(os.environ.get("CW_MAX_UPLOAD_MB", "200")) * 1024 * 1024,
    )
