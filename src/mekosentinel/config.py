from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class MekoConfig:
    base_url: str
    token: str
    timeout_s: float = 30.0

    @property
    def mcp_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/mcp"

    @property
    def rest_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/api/v1"


def resolve_meko_token() -> str:
    env_tok = os.environ.get("MEKO_TOKEN", "").strip()
    if env_tok:
        return env_tok
    meko_bin = shutil.which("meko") or os.path.expanduser("~/.local/bin/meko")
    if os.path.exists(meko_bin):
        out = subprocess.check_output([meko_bin, "token"], text=True, timeout=5).strip()
        if out:
            return out
    raise RuntimeError(
        "Meko auth token not found. Start Meko (meko start) or set MEKO_TOKEN."
    )


def load_config() -> MekoConfig:
    base_url = os.environ.get("MEKO_URL", "http://127.0.0.1:7777").strip()
    token = resolve_meko_token()
    return MekoConfig(base_url=base_url, token=token)
