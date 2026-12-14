"""Local JSON persistence for SBOM imports (one file per import) and dataset merging."""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from impactgraph.graph import validate_dataset
from impactgraph.models import NormalizedDataset

from .importer import SBOMImportError, apply_sbom
from .models import SBOMRecord
from .parser import SBOMValidationError, parse_cyclonedx


_ID_RE = re.compile(r"^sbom-[0-9a-f]{12}$")
MAX_COMPONENTS = int(os.environ.get("IMPACTGRAPH_MAX_SBOM_COMPONENTS", "5000"))


def data_dir() -> Path:
    d = Path(os.environ.get("IMPACTGRAPH_DATA_DIR") or Path(__file__).resolve().parents[2] / "data_store") / "sboms"
    d.mkdir(parents=True, exist_ok=True)
    return d


def revision() -> tuple:
    """Cheap change marker for cache invalidation (file names + mtimes)."""
    return tuple(sorted((p.name, p.stat().st_mtime_ns) for p in data_dir().glob("sbom-*.json")))


def list_records() -> list[SBOMRecord]:
    recs = [SBOMRecord.model_validate_json(p.read_text(encoding="utf-8")) for p in data_dir().glob("sbom-*.json")]
    return sorted(recs, key=lambda r: (r.seq, r.sbom_id))


def get_record(sbom_id: str) -> SBOMRecord | None:
    if not _ID_RE.match(sbom_id):
        return None
    p = data_dir() / f"{sbom_id}.json"
    return SBOMRecord.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None


def delete_record(sbom_id: str) -> bool:
    if not _ID_RE.match(sbom_id):
        return False
    p = data_dir() / f"{sbom_id}.json"
    if p.exists():
        p.unlink()
        return True
    return False


def delete_all() -> list[str]:
    """Remove every persisted import (restores the base dataset). Returns the removed SBOM ids."""
    ids = []
    for p in sorted(data_dir().glob("sbom-*.json")):
        ids.append(p.stem)
        p.unlink()
    return ids


def merged_dataset(base: NormalizedDataset) -> NormalizedDataset:
    """Base dataset + every persisted SBOM import re-applied in sequence order."""
    ds = base
    for r in list_records():
        ds, _ = apply_sbom(ds, r.normalized, r.application_id)
    return ds


def import_sbom(base: NormalizedDataset, doc: Any, application_id: str | None, filename: str | None = None) -> tuple[SBOMRecord, bool]:
    """Validate, normalize, integrate and persist. Returns (record, already_imported)."""
    ncomp = len(doc.get("components", [])) if isinstance(doc, dict) and isinstance(doc.get("components"), list) else 0
    if ncomp > MAX_COMPONENTS:
        raise SBOMImportError(f"SBOM has {ncomp} components (limit {MAX_COMPONENTS}; set IMPACTGRAPH_MAX_SBOM_COMPONENTS to raise it)")
    nsbom = parse_cyclonedx(doc)  # raises SBOMValidationError
    digest = hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + (application_id or "").encode()).hexdigest()
    sbom_id = "sbom-" + digest[:12]
    existing = get_record(sbom_id)
    if existing:
        return existing, True
    current = merged_dataset(base)
    merged, summary = apply_sbom(current, nsbom, application_id)
    errs = validate_dataset(merged).errors
    if errs:
        raise SBOMImportError("import would make the dataset invalid: " + "; ".join(errs[:5]))
    seq = max([r.seq for r in list_records()], default=0) + 1
    rec = SBOMRecord(sbom_id=sbom_id, seq=seq, filename=filename, imported_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     application_id=application_id, content_sha256=digest, normalized=nsbom, summary=summary)
    (data_dir() / f"{sbom_id}.json").write_text(rec.model_dump_json(indent=1), encoding="utf-8")
    return rec, False
