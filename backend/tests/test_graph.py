import copy

import networkx as nx
import pytest

from impactgraph.graph import (GraphValidationError, build_graph, edges_by_type, nodes_by_type,
                               software_consumers, summarize, validate_dataset, zone_members)
from impactgraph.models import Relationship


def test_graph_builds(graph, dataset):
    assert isinstance(graph, nx.MultiDiGraph)
    assert graph.number_of_nodes() == len(dataset.nodes)
    assert graph.number_of_edges() == len(dataset.relationships)


def test_validation_clean(bundle):
    assert bundle.report.ok, bundle.report.errors
    assert bundle.report.warnings == []


def test_node_attributes(graph):
    d = graph.nodes["app-erp"]
    assert d["type"] == "application" and d["zone"] == "z-apps" and d["criticality"] == 5


def test_zone_assignment_and_cross_zone(graph):
    assert "stu-ep-laptops" in zone_members(graph, "z-student")
    k = "acce__stu-ep-laptops__app-student-portal"
    e = graph.edges["stu-ep-laptops", "app-student-portal", k]
    assert e["crosses_zone"] and e["source_zone"] == "z-student" and e["target_zone"] == "z-dmz"


def test_directed_relationships_preserved(graph):
    # one-way policy flows and logical edges are not bidirectional
    assert graph.has_edge("per-perimeter-firewall", "per-waf")
    assert not graph.has_edge("per-waf", "per-perimeter-firewall")
    assert graph.has_edge("core-sw-a", "per-perimeter-firewall")
    assert not graph.has_edge("per-perimeter-firewall", "core-sw-a")  # internet can't enter core directly
    assert graph.has_edge("adm-ep-it-admin", "svc-ad", key="mana__adm-ep-it-admin__svc-ad")
    assert not graph.has_edge("svc-ad", "adm-ep-it-admin", key="mana__svc-ad__adm-ep-it-admin")
    assert graph.has_edge("adm-ep-it-admin", "core-sw-a", key="mana__adm-ep-it-admin__core-sw-a")
    assert not graph.has_edge("core-sw-a", "adm-ep-it-admin", key="mana__core-sw-a__adm-ep-it-admin")


def test_multiple_relationship_types_between_same_pair(graph):
    types = {d["type"] for d in graph.get_edge_data("adm-ep-it-admin", "svc-ad").values()}
    assert {"management", "trust"} <= types
    assert graph.number_of_edges("adm-ep-it-admin", "svc-ad") >= 2


def test_software_dependencies(graph):
    assert len(edges_by_type(graph, "software_dependency")) > 20
    assert "app-erp" in software_consumers(graph, "pkg-log4j-core")
    # transitive: finance -> jackson-databind direct; erp -> spring-web -> jackson-databind
    assert "app-erp" in software_consumers(graph, "pkg-jackson-databind")
    assert "app-exam-mgmt" in software_consumers(graph, "pkg-urllib3")  # via requests
    assert "app-exam-mgmt" in software_consumers(graph, "pkg-openssl")  # via requests->urllib3->openssl
    assert "app-student-portal" not in software_consumers(graph, "pkg-log4j-core")


def test_security_controls_attached(graph):
    assert "ctl-perimeter-acl" in graph.nodes["per-perimeter-firewall"]["controls_deployed"]
    assert "ctl-mfa-vpn" in graph.nodes["per-vpn-gateway"]["controls_candidate"]
    assert "ctl-guest-isolation" in graph.nodes["gst-ep-devices"]["controls_deployed"]
    e = graph.edges["dmz-switch", "core-internal-firewall", "netw__dmz-switch__core-internal-firewall"]
    assert "ctl-acl-dmz-to-core" in e["controls_candidate"]


def test_summary(graph):
    s = summarize(graph)
    assert s["node_count"] == 119
    assert len(s["edges_by_type"]) == 11
    assert s["synthetic"] is True


def test_typed_queries(graph):
    assert len(nodes_by_type(graph, "database")) == 10
    assert len(nodes_by_type(graph, "software_dependency")) == 15


# ---------- validation negative tests
def _mutated(dataset):
    return dataset.model_copy(deep=True)


def test_detects_duplicate_ids(dataset):
    ds = _mutated(dataset)
    ds.nodes.append(ds.nodes[0].model_copy())
    rep = validate_dataset(ds)
    assert any("Duplicate node id" in e for e in rep.errors)
    with pytest.raises(GraphValidationError):
        build_graph(ds)


def test_detects_missing_node_reference(dataset):
    ds = _mutated(dataset)
    r = ds.relationships[0].model_copy(update={"id": "bad-1", "target": "ghost-node"})
    ds.relationships.append(r)
    assert any("missing reference" in e for e in validate_dataset(ds).errors)


def test_detects_invalid_relationship_semantics(dataset):
    ds = _mutated(dataset)
    ds.relationships.append(Relationship(id="bad-2", source="db-erp", target="app-erp", type="authentication"))
    assert any("not valid from" in e for e in validate_dataset(ds).errors)


def test_detects_invalid_node_type_via_unvalidated_construct(dataset):
    ds = _mutated(dataset)
    ds.nodes[0] = ds.nodes[0].model_construct(**{**ds.nodes[0].model_dump(), "type": "toaster"})
    assert any("invalid node type" in e for e in validate_dataset(ds).errors)


def test_detects_bad_dependency_definitions(dataset):
    ds = _mutated(dataset)
    ds.relationships.append(Relationship(id="bad-3", source="app-erp", target="pkg-django", type="software_dependency"))
    ds.relationships.append(Relationship(id="bad-4", source="pkg-django", target="pkg-requests", type="software_dependency",
                                         dependency_scope="direct"))
    ds.relationships.append(Relationship(id="bad-5", source="app-erp", target="svc-ad", type="software_dependency",
                                         dependency_scope="direct"))
    errs = validate_dataset(ds).errors
    assert any("bad-3" in e and "dependency_scope" in e for e in errs)
    assert any("bad-4" in e for e in errs)
    assert any("bad-5" in e for e in errs)


def test_detects_dependency_cycle(dataset):
    ds = _mutated(dataset)
    ds.relationships.append(Relationship(id="cyc", source="pkg-jackson-databind", target="pkg-spring-web",
                                         type="software_dependency", dependency_scope="transitive"))
    assert any("cycle" in e for e in validate_dataset(ds).errors)


def test_detects_unknown_zone_and_control_target(dataset):
    ds = _mutated(dataset)
    ds.nodes[0] = ds.nodes[0].model_copy(update={"zone": "z-nowhere"})
    ds.controls[0] = ds.controls[0].model_copy(update={"targets_nodes": ["ghost"]})
    errs = validate_dataset(ds).errors
    assert any("unknown zone" in e for e in errs) and any("unknown target node" in e for e in errs)
