"""Request guards, SBOM id validation and model-file integrity checks."""

from fastapi.testclient import TestClient

import impactgraph.api.main as main
from impactgraph.api import limits
from impactgraph.integrity import verify_digest, write_digest
from impactgraph.ml import models as M
from impactgraph.sbom import get_record
from impactgraph.sbom.store import delete_record

client = TestClient(main.app)


def test_oversized_body_rejected(monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 100)
    r = client.post("/api/sboms/upload", json={"bom": {"x": "y" * 500}})
    assert r.status_code == 413


def test_busy_server_returns_429():
    held = [limits._sem.acquire(blocking=False) for _ in range(limits.MAX_CONCURRENT_HEAVY)]
    try:
        assert all(held)
        r = client.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 10})
        assert r.status_code == 429
    finally:
        for _ in held:
            limits._sem.release()
    assert client.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 10}).status_code == 200


def test_sbom_id_must_match_pattern():
    assert get_record("../../secrets") is None
    assert delete_record("..\\..\\x") is False
    assert client.get("/api/sboms/not-an-id").status_code == 404


def test_integrity_sidecar(tmp_path):
    f = tmp_path / "m.joblib"
    f.write_bytes(b"model")
    assert not verify_digest(f)            # no sidecar -> untrusted
    write_digest(f)
    assert verify_digest(f)
    f.write_bytes(b"tampered")
    assert not verify_digest(f)


def test_unsigned_model_file_is_never_unpickled(tmp_path, monkeypatch):
    monkeypatch.setenv("IMPACTGRAPH_MODEL_DIR", str(tmp_path))
    bad = tmp_path / "ml_models.joblib"
    bad.write_bytes(b"not a pickle we wrote")
    assert M.load_models(auto_train=False) is None
    assert not bad.exists()
    assert M.status()["trained"] is False
