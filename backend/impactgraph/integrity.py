"""Integrity check for pickle-based model files: a SHA-256 sidecar written when this application saves a model.

joblib/pickle can execute code on load, so a file is only loaded if its digest matches the sidecar written at save time.
This detects tampering or foreign files in the model directory; it does not protect against an attacker who can write both files.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def _digest(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_digest(p: Path) -> None:
    Path(str(p) + ".sha256").write_text(_digest(p), encoding="utf-8")


def verify_digest(p: Path) -> bool:
    s = Path(str(p) + ".sha256")
    return s.exists() and s.read_text(encoding="utf-8").strip() == _digest(p)
