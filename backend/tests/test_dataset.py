from collections import Counter

import pytest

from impactgraph.adapters import (ADAPTERS, DatasetLoadError, RVCEDatasetAdapter,
                                  SyntheticCampusAdapter, load_dataset)
from impactgraph.models import NodeType, NormalizedDataset


def test_dataset_loads(dataset):
    assert isinstance(dataset, NormalizedDataset)
    assert dataset.metadata.synthetic is True
    assert "NOT RVCE" in dataset.metadata.disclaimer


def test_node_count_in_range(dataset):
    assert 85 <= len(dataset.nodes) <= 125  # ~85-110 synthetic + campus additions (v1.1)


def test_node_ids_unique(dataset):
    ids = [n.id for n in dataset.nodes]
    assert len(ids) == len(set(ids))
    rids = [r.id for r in dataset.relationships]
    assert len(rids) == len(set(rids))


def test_edges_reference_valid_nodes(dataset):
    ids = {n.id for n in dataset.nodes}
    for r in dataset.relationships:
        assert r.source in ids and r.target in ids, r.id


def test_zones_assigned(dataset):
    zones = {z.id for z in dataset.zones}
    assert all(n.zone in zones for n in dataset.nodes)
    for required in ("z-external", "z-perimeter", "z-core", "z-student", "z-guest", "z-labs", "z-faculty",
                     "z-admin", "z-dmz", "z-services", "z-vendor", "z-cloud", "z-software"):
        assert required in zones
        assert any(n.zone == required for n in dataset.nodes), required


def test_all_node_types_present(dataset):
    assert {n.type for n in dataset.nodes} == set(NodeType)


def test_third_party_dependencies_represented(dataset):
    pkgs = [n for n in dataset.nodes if n.type == NodeType.SOFTWARE_DEPENDENCY]
    assert len(pkgs) >= 10 and all(p.purl and p.version for p in pkgs)
    assert any(v for p in pkgs for v in p.vulnerabilities)
    assert all(v.id.startswith("SYN-") for n in dataset.nodes for v in n.vulnerabilities)
    assert any(n.type == NodeType.VENDOR for n in dataset.nodes)
    assert any(n.type == NodeType.API for n in dataset.nodes)
    assert any(n.type == NodeType.CLOUD_SERVICE for n in dataset.nodes)


def test_continuity_rules_configured_in_data(dataset):
    assert len(dataset.continuity_rules) >= 8


def test_fingerprint_stable(dataset):
    assert dataset.fingerprint() == load_dataset().fingerprint()


def test_adapter_registry_and_future_adapter_contract():
    assert {"synthetic_campus", "rvce"} <= set(ADAPTERS)
    with pytest.raises(NotImplementedError):
        RVCEDatasetAdapter("nowhere").load()
    with pytest.raises(KeyError):
        load_dataset("nope")


def test_adapter_output_is_normalized_schema_roundtrip(dataset):
    again = NormalizedDataset.model_validate(dataset.model_dump(mode="json"))
    assert again.fingerprint() == dataset.fingerprint()


def test_invalid_node_type_rejected_on_load(tmp_path):
    import json, shutil
    from impactgraph.adapters import DEFAULT_SYNTHETIC_DIR
    shutil.copytree(DEFAULT_SYNTHETIC_DIR, tmp_path / "d")
    nodes = json.loads((tmp_path / "d" / "nodes.json").read_text())
    nodes[0]["type"] = "toaster"
    (tmp_path / "d" / "nodes.json").write_text(json.dumps(nodes))
    with pytest.raises(DatasetLoadError):
        SyntheticCampusAdapter(tmp_path / "d").load()


def test_missing_fixture_file(tmp_path):
    with pytest.raises(DatasetLoadError):
        SyntheticCampusAdapter(tmp_path).load()
