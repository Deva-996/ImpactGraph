import copy
import json
from pathlib import Path

import pytest

from impactgraph.graph import build_graph, validate_dataset
from impactgraph.models import EntryPoint
from impactgraph.sbom import (SBOMImportError, SBOMValidationError, apply_sbom, canonical_purl, delete_record, get_record,
                              import_sbom, list_records, merged_dataset, parse_cyclonedx)
from impactgraph.simulation import SimulationConfig, build_transition_table, get_scenario, run_simulation
from impactgraph.sbom.store import data_dir

SAMPLES = Path(__file__).resolve().parents[1] / "impactgraph" / "data" / "sboms"


def load(name):
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


NODE = "sample_nodejs_student_portal.cdx.json"
PY = "sample_python_exam_management.cdx.json"


@pytest.fixture(autouse=True)
def clean_store():
    for p in data_dir().glob("sbom-*.json"):
        p.unlink()
    yield
    for p in data_dir().glob("sbom-*.json"):
        p.unlink()


def tiny(components, deps=None, root="root", **extra):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"component": {"bom-ref": root, "type": "application", "name": "tiny", "version": "1"}},
           "components": [{"bom-ref": c, "type": "library", "name": c, "version": "1.0", "purl": f"pkg:npm/{c}@1.0"} for c in components]}
    if deps is not None:
        doc["dependencies"] = [{"ref": k, "dependsOn": v} for k, v in deps.items()]
    doc.update(extra)
    return doc


# ---------------------------------------------------------------- parsing
def test_parses_sample_syft_style_sbom():
    n = parse_cyclonedx(load(NODE))
    assert n.spec_version == "1.5" and n.application_name == "student-portal" and any("syft" in t for t in n.tools)
    assert len(n.components) == 52
    by = {c.name: c for c in n.components}
    assert by["express"].purl == "pkg:npm/express@4.17.1" and by["express"].version == "4.17.1" and by["express"].ecosystem == "npm"
    assert by["follow-redirects"].licenses == ["MIT"]
    assert sum(c.scope == "direct" for c in n.components) == 3 and sum(c.scope == "transitive" for c in n.components) == 49
    assert {c.name for c in n.components if c.scope == "direct"} == {"express", "lodash", "axios"}
    assert any("type 'file' not imported" in w for w in n.warnings)  # non-package components are skipped explicitly


def test_purl_canonicalisation():
    assert canonical_purl("pkg:npm/Express@4.17.1?package-id=abc#frag") == "pkg:npm/express@4.17.1"
    assert canonical_purl("pkg:pypi/Et_Xmlfile@1.1.0") == "pkg:pypi/et-xmlfile@1.1.0"


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d.update(bomFormat="SPDX"), "bomFormat"),
    (lambda d: d.update(specVersion="1.2"), "unsupported specVersion"),
    (lambda d: d.update(specVersion=None), "unsupported specVersion"),
    (lambda d: d.update(components="nope"), "components must be an array"),
    (lambda d: d["components"].append({"type": "library"}), "name is required"),
    (lambda d: d.update(dependencies=[{"dependsOn": []}]), "ref is required"),
    (lambda d: d.update(dependencies=[{"ref": "a", "dependsOn": "b"}]), "dependsOn must be an array"),
    (lambda d: d.update(vulnerabilities=[{"description": "no id"}]), "id is required"),
])
def test_invalid_sbom_rejected(mutate, msg):
    doc = tiny(["a"])
    mutate(doc)
    with pytest.raises(SBOMValidationError) as e:
        parse_cyclonedx(doc)
    assert any(msg in x for x in e.value.errors)


def test_non_object_rejected():
    for bad in ([], "x", None, 5):
        with pytest.raises(SBOMValidationError):
            parse_cyclonedx(bad)


def test_direct_and_transitive_extraction_with_nesting():
    doc = tiny(["a", "b", "c", "d"], {"root": ["a"], "a": ["b"], "b": ["c"]})
    doc["components"][3]["components"] = [{"bom-ref": "n", "type": "library", "name": "nested", "version": "1", "purl": "pkg:npm/nested@1"}]
    doc["components"][0]["components"] = [{"bom-ref": "bundled", "type": "library", "name": "bundled", "version": "2", "purl": "pkg:npm/bundled@2"}]
    n = parse_cyclonedx(doc)
    sc = {c.name: c.scope for c in n.components}
    assert sc["a"] == "direct" and sc["b"] == "transitive" and sc["c"] == "transitive"  # chain a -> b -> c
    assert sc["bundled"] == "transitive"  # nested under a direct dependency => implied dependency
    assert sc["d"] == "unattached" and sc["nested"] == "unattached"
    assert any(e.origin == "nested" and e.scope == "transitive" for e in n.edges)


def test_missing_dependencies_reported_explicitly():
    n = parse_cyclonedx(tiny(["a"], {"root": ["a", "ghost"], "a": ["phantom"], "zzz": ["a"]}))
    refs = {u["ref"] for u in n.unresolved_dependencies}
    assert {"ghost", "phantom", "zzz"} <= refs
    assert not any(e.target in ("ghost", "phantom") for e in n.edges)


def test_no_dependency_graph_assumes_direct_with_warning():
    n = parse_cyclonedx(tiny(["a", "b"]))
    assert {c.scope for c in n.components} == {"direct"} and any("no dependency graph" in w for w in n.warnings)


def test_cycles_and_self_dependencies_reported_as_invalid():
    n = parse_cyclonedx(tiny(["a", "b"], {"root": ["a"], "a": ["b", "a"], "b": ["a"]}))
    reasons = " ".join(i["reason"] for i in n.invalid_relationships)
    assert "self-dependency" in reasons and "cycle" in reasons


def test_duplicate_components_merged():
    doc = tiny(["a"], {"root": ["a"]})
    doc["components"].append({"bom-ref": "a2", "type": "library", "name": "a", "version": "1.0", "purl": "pkg:npm/a@1.0?x=1"})
    n = parse_cyclonedx(doc)
    assert len(n.components) == 1 and any("duplicate component" in w for w in n.warnings)


def test_component_without_purl_gets_derived_identity():
    doc = tiny([], {"root": ["x"]})
    doc["components"] = [{"bom-ref": "x", "type": "library", "name": "Foo", "version": "3"}]
    n = parse_cyclonedx(doc)
    assert n.components[0].key == "pkg:generic/foo@3" and any("no purl" in w for w in n.warnings)


# ---------------------------------------------------------------- vulnerabilities (only supplied evidence)
def test_vulnerability_metadata_imported_only_when_supplied():
    n = parse_cyclonedx(load(PY))
    by = {c.name: c for c in n.components}
    v = by["pillow"].vulnerabilities[0]
    assert v.id == "SYN-SBOM-0001" and v.cvss == 6.1 and v.exploit_available and v.patch_available
    s = by["sqlparse"].vulnerabilities[0]
    assert s.cvss_derived_from_severity and s.cvss == 3.0 and any("band value" in w for w in n.warnings)
    assert all(not c.vulnerabilities for c in parse_cyclonedx(load(NODE)).components)  # none supplied => none invented


def test_vulnerability_without_rating_or_target_is_not_imported():
    doc = tiny(["a"], {"root": ["a"]}, vulnerabilities=[
        {"id": "X-1", "affects": [{"ref": "a"}]}, {"id": "X-2", "ratings": [{"score": 5}], "affects": [{"ref": "nope"}]}])
    n = parse_cyclonedx(doc)
    assert not n.components[0].vulnerabilities
    assert any("no rating" in w for w in n.warnings) and any("unknown component" in u["reason"] for u in n.unresolved_dependencies)


# ---------------------------------------------------------------- graph integration
def test_import_summary_and_graph_integration(dataset):
    ds2, s = apply_sbom(dataset, parse_cyclonedx(load(NODE)), "app-student-portal")
    assert (s.total_components, s.direct_dependencies, s.transitive_dependencies) == (52, 3, 49)
    assert s.new_nodes == 50 and s.matched_components == 2 and s.vulnerability_findings == 0
    assert s.application == "app-student-portal" and s.unresolved_components and s.warnings
    assert validate_dataset(ds2).ok
    g = build_graph(ds2).graph
    assert g.number_of_nodes() == len(dataset.nodes) + 50 and len(dataset.nodes) == 119  # base dataset untouched
    # direction: application -> package, package -> package
    dep = [e for e in g.out_edges("app-student-portal", keys=True, data=True) if e[3]["type"] == "software_dependency"]
    assert {e[1] for e in dep} >= {"pkg-express", "pkg-lodash", "pkg-npm-axios-0-21-1"}
    assert g.has_edge("pkg-express", "pkg-npm-qs-6-7-0", key="soft__pkg-express__pkg-npm-qs-6-7-0")
    assert not g.has_edge("pkg-npm-qs-6-7-0", "pkg-express")
    n = g.nodes["pkg-npm-qs-6-7-0"]
    assert n["zone"] == "z-software" and n["synthetic"] is False and n["purl"] == "pkg:npm/qs@6.7.0" and n["vulnerabilities"] == []
    assert g.has_edge("ven-open-source-registries", "pkg-npm-qs-6-7-0")  # registry vendor supplies new packages


def test_existing_relationships_not_duplicated_and_matches_reused(dataset):
    ds2, s = apply_sbom(dataset, parse_cyclonedx(load(NODE)), "app-student-portal")
    assert s.existing_relationships_skipped == 2  # app-student-portal -> express / lodash already existed
    ds3, s2 = apply_sbom(dataset, parse_cyclonedx(load(PY)), "app-exam-mgmt")
    assert s2.matched_components == 4 and s2.new_nodes == 11 and s2.vulnerability_findings == 2 and s2.existing_relationships_skipped == 4
    pillow = next(n for n in ds3.nodes if n.id == "pkg-pillow")
    assert {v.id for v in pillow.vulnerabilities} == {"SYN-2026-0004", "SYN-SBOM-0001"}  # merged, not replaced
    assert len({n.id for n in ds3.nodes}) == len(ds3.nodes)


def test_association_errors(dataset):
    nb = parse_cyclonedx(load(NODE))
    with pytest.raises(SBOMImportError):
        apply_sbom(dataset, nb, "ghost-app")
    with pytest.raises(SBOMImportError):
        apply_sbom(dataset, nb, "db-erp")  # a database cannot consume packages
    ds2, s = apply_sbom(dataset, nb, None)  # unassociated import is allowed, explicitly warned
    assert s.new_relationships > 0 and any("not associated" in w for w in s.warnings)
    g = build_graph(ds2).graph
    assert not g.has_edge("app-student-portal", "pkg-npm-axios-0-21-1")  # unassociated import: no application edge invented


def test_cycle_against_existing_graph_rejected(dataset):
    # existing: pkg-requests -> pkg-urllib3 -> pkg-openssl. Declare openssl -> requests: would close a loop.
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"bom-ref": "r", "type": "application", "name": "x"}},
           "components": [{"bom-ref": "o", "type": "library", "name": "openssl", "version": "1.1.1k", "purl": "pkg:generic/openssl@1.1.1k"},
                          {"bom-ref": "q", "type": "library", "name": "requests", "version": "2.25.0", "purl": "pkg:pypi/requests@2.25.0"}],
           "dependencies": [{"ref": "r", "dependsOn": ["o"]}, {"ref": "o", "dependsOn": ["q"]}]}
    ds2, s = apply_sbom(dataset, parse_cyclonedx(doc), "app-exam-mgmt")
    assert any("cycle" in i["reason"] for i in s.invalid_relationships)
    assert validate_dataset(ds2).ok


# ---------------------------------------------------------------- persistence
def test_import_persists_dedupes_and_merges(dataset):
    rec, dup = import_sbom(dataset, load(NODE), "app-student-portal", "a.json")
    assert not dup and get_record(rec.sbom_id).summary == rec.summary
    rec2, dup2 = import_sbom(dataset, load(NODE), "app-student-portal", "a.json")
    assert dup2 and rec2.sbom_id == rec.sbom_id and len(list_records()) == 1  # same SBOM twice: no duplicates
    rec3, _ = import_sbom(dataset, load(PY), "app-exam-mgmt", "b.json")
    assert [r.seq for r in list_records()] == [1, 2]
    merged = merged_dataset(dataset)
    assert len(merged.nodes) == 119 + 50 + 11 and validate_dataset(merged).ok
    assert merged.fingerprint() == merged_dataset(dataset).fingerprint()  # deterministic re-application
    assert delete_record(rec.sbom_id) and len(merged_dataset(dataset).nodes) == 119 + 11


def test_overlapping_sboms_do_not_duplicate_components(dataset):
    d1 = tiny(["shared", "only1"], {"root": ["shared", "only1"]})
    d2 = tiny(["shared", "only2"], {"root": ["shared", "only2"]})
    import_sbom(dataset, d1, "app-website")
    rec, _ = import_sbom(dataset, d2, "app-library")
    assert rec.summary.matched_components == 1 and rec.summary.new_nodes == 1
    m = merged_dataset(dataset)
    assert sum(1 for n in m.nodes if n.purl == "pkg:npm/shared@1.0") == 1


def test_invalid_import_leaves_store_untouched(dataset):
    with pytest.raises(SBOMValidationError):
        import_sbom(dataset, {"bomFormat": "nope"}, None)
    assert list_records() == []


# ---------------------------------------------------------------- supply-chain simulation on imported dependencies
def test_package_to_application_propagation_uses_imported_graph(dataset):
    ds2, _ = apply_sbom(dataset, parse_cyclonedx(load(NODE)), "app-student-portal")
    g = build_graph(ds2).graph
    sc = get_scenario(ds2, "sc-dependency-compromise")
    table = build_transition_table(g, sc.model_copy(update={"entry_points": [EntryPoint(node="pkg-npm-qs-6-7-0", initial_probability=1.0)]}))
    sw = [t for t in table if t.rel_type == "software_dependency"]
    assert all(t.direction == "reverse" for t in sw)
    assert any(t.src == "pkg-npm-qs-6-7-0" and t.dst == "pkg-express" for t in sw)  # compromised dependency -> its consumer
    assert not any(t.src == "app-student-portal" and t.dst.startswith("pkg-") for t in sw)  # never application -> package
    cfg = SimulationConfig(scenario_id=sc.id, trials=2000, seed=1, control_set="none",
                           entry_override=[EntryPoint(node="pkg-npm-qs-6-7-0", initial_probability=1.0)])
    r = run_simulation(g, sc, cfg)
    p = {n.id: n.compromise_probability for n in r.nodes}
    assert p["pkg-npm-qs-6-7-0"] == 1.0 and p["pkg-express"] > 0.1 and p["app-student-portal"] > 0
    assert p["pkg-npm-axios-0-21-1"] == 0.0  # unrelated sibling package is never reached "downwards"
    assert any(path.nodes[0] == "pkg-npm-qs-6-7-0" and "app-student-portal" in path.nodes for path in r.top_paths + r.best_path_per_target)


def test_vulnerable_package_is_not_automatically_compromised(dataset):
    ds2, _ = apply_sbom(dataset, parse_cyclonedx(load(PY)), "app-exam-mgmt")
    g = build_graph(ds2).graph
    assert g.nodes["pkg-pillow"]["vulnerabilities"]
    sc = get_scenario(ds2, "sc-student-device")  # attack that never touches dependencies
    r = run_simulation(g, sc, SimulationConfig(scenario_id=sc.id, trials=500))
    assert next(n for n in r.nodes if n.id == "pkg-pillow").compromise_probability == 0.0


def test_entry_override_validation(dataset):
    g = build_graph(dataset).graph
    sc = get_scenario(dataset, "sc-dependency-compromise")
    with pytest.raises(ValueError):
        run_simulation(g, sc, SimulationConfig(scenario_id=sc.id, entry_override=[EntryPoint(node="nope", initial_probability=1)]))
