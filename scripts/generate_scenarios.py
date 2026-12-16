"""Authoring helper: writes data/synthetic_campus/scenarios.json (HYPOTHETICAL scenario assumptions).

Usage: python scripts/generate_scenarios.py backend/impactgraph/data/synthetic_campus
The JSON file is the source of truth; this script only avoids repeating shared rule definitions.
"""
import json
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
ALL_TYPES = ["infrastructure_asset", "application", "database", "network_device", "endpoint_group",
             "vendor", "api", "cloud_service", "software_dependency"]  # external_network is never compromised
TARGETS = ["app-erp", "app-finance", "app-exam-mgmt", "db-student-records", "db-erp", "db-finance", "db-exam",
           "db-identity", "svc-ad", "svc-sso-idp", "svc-vm-cluster"]
IMPACT = ["Confidentiality/integrity loss of student, exam and financial records",
          "Loss of identity services (SSO/directory) blocking all applications",
          "Disruption of examination and fee-payment operations"]


def rule(id, rel, direction="forward", net=False, perm="none", override=None, scale=1.0, src=None, tgt=None, why="", default=0.1):
    return dict(id=id, relationship_type=rel, direction=direction, min_permission=perm, source_types=src or [],
                target_types=tgt or [], requires_network_path=net, base_probability_override=override,
                default_probability=default, probability_scale=scale, rationale=why)


NET = rule("net-lateral", "network_connection", why="Lateral movement over permitted network flows")
ACC = rule("access-use", "access", net=True, perm="read", why="Use of an existing logical access permission (needs a network path)")
AUTH = rule("auth-abuse", "authentication", net=True, perm="read", why="Abuse of a compromised host's identity-service session/tokens")
DATA = rule("data-access", "data_access", net=True, perm="read", why="Use of application/service data-store credentials")
MGMT = rule("mgmt-channel", "management", net=True, perm="read", why="Abuse of administrative/management channel")
TRUST = rule("trust-abuse", "trust", net=True, why="Impersonation/abuse of a trust relationship (source vouches for target)")
HOST_UP = rule("hypervisor-escape", "hosted_on", override=0.05, why="Guest-to-host escape: rare, low assumed probability")
HOST_DOWN = rule("hypervisor-takeover", "hosted_on", direction="reverse", override=0.8,
                 why="Compromised host/platform controls every guest it hosts (shared fate)")
API_FWD = rule("api-call-abuse", "api_integration", net=True, why="Compromised application abuses its API credentials")
API_REV = rule("api-response-poisoning", "api_integration", direction="reverse", scale=2.0,
               why="Compromised external API poisons responses/tokens consumed by the calling application")
SW_REV = rule("package-to-consumer", "software_dependency", direction="reverse",
              why="Edge is consumer->package; a compromised package affects its consumers (reverse), incl. transitive chains")
VSUP = rule("vendor-to-product", "vendor_supplies", scale=3.0, src=["vendor"],
            why="Compromised vendor can tamper with the product/service/package it supplies (not with unrelated assets)")

COMMON_CTRL = ["mfa", "network_segmentation", "firewall_acl", "least_privilege", "dependency_patching", "vendor_restriction",
               "api_authentication", "ids_monitoring", "endpoint_protection"]
SC = []

SC.append(dict(
    id="sc-student-device", name="Compromised student device", category="internal_endpoint_compromise",
    description="Malware or a stolen session on an unmanaged student device (laptop/mobile/BYOD) is used to pivot into campus services.",
    mitre_techniques=["T1078 Valid Accounts", "T1021 Remote Services", "T1210 Exploitation of Remote Services", "T1550 Use Alternate Authentication Material"],
    entry_points=[dict(node="stu-ep-laptops", initial_probability=0.6, rationale="large unmanaged population"),
                  dict(node="stu-ep-mobiles", initial_probability=0.4, rationale="mobile-only, limited access"),
                  dict(node="stu-ep-byod", initial_probability=0.8, rationale="legacy/unpatched OS")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Attacker controls code on a student device group", "Network reachability from the student zone to the target"],
    required_permissions=["Logical access edges need >= read permission", "Management edges need >= read permission and admin credentials"],
    condition_probabilities=dict(credential=0.5, admin_credential=0.1, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

SC.append(dict(
    id="sc-faculty-credential", name="Faculty credential compromise", category="credential_compromise",
    description="Phished/stolen faculty credentials are replayed against portals, VPN and file shares. No malware on the device is assumed, so raw network lateral movement is NOT used.",
    mitre_techniques=["T1566 Phishing", "T1078 Valid Accounts", "T1021 Remote Services", "T1550 Use Alternate Authentication Material"],
    entry_points=[dict(node="fac-ep-laptops", initial_probability=0.5), dict(node="fac-ep-desktops", initial_probability=0.3),
                  dict(node="fac-ep-research", initial_probability=0.25), dict(node="fac-ep-hod", initial_probability=0.15,
                  rationale="smaller group but higher privilege")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[ACC, AUTH, DATA, TRUST, MGMT, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Attacker holds valid faculty credentials", "Target service reachable (campus or via VPN)"],
    required_permissions=["Only access edges the faculty identity actually holds (>= read)"],
    condition_probabilities=dict(credential=0.9, admin_credential=0.05, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

pk = lambda n, p: dict(node=f"pkg-{n}", initial_probability=p)
SC.append(dict(
    id="sc-dependency-compromise", name="Malicious or vulnerable third-party dependency", category="software_supply_chain",
    description="A package used by campus applications is malicious/exploited. Because edges are consumer->package, the package-to-consumer step traverses dependency edges in REVERSE; a vulnerable package is only an entry candidate, never automatically compromised.",
    mitre_techniques=["T1195.001 Compromise Software Dependencies and Development Tools", "T1195.002 Compromise Software Supply Chain", "T1190 Exploit Public-Facing Application"],
    entry_points=[pk("log4j-core", 0.45), pk("commons-text", 0.35), pk("lodash", 0.30), pk("moodle-plugin-quiz", 0.30),
                  pk("openssl", 0.25), pk("jackson-databind", 0.20), pk("pillow", 0.15), pk("urllib3", 0.10)],
    applicable_node_types=ALL_TYPES,
    transition_rules=[SW_REV, NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Package is present in the consumer's dependency tree (direct or transitive)", "Consumer loads/executes the package"],
    required_permissions=["Code execution inside the consumer inherits the consumer's own access edges"],
    condition_probabilities=dict(package_compromise=1.0, credential=0.3, admin_credential=0.1, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS, potential_impact=IMPACT))

SC.append(dict(
    id="sc-vendor-compromise", name="Compromised third-party vendor or external API", category="third_party_compromise",
    description="A vendor or externally hosted API is compromised. Vendor reach is limited to explicit supply/access/management/trust/API relationships; it never receives blanket network access.",
    mitre_techniques=["T1199 Trusted Relationship", "T1195 Supply Chain Compromise", "T1078 Valid Accounts"],
    entry_points=[dict(node="ven-managed-it", initial_probability=0.30, rationale="privileged remote access"),
                  dict(node="ven-erp", initial_probability=0.30), dict(node="ven-library-saas", initial_probability=0.30),
                  dict(node="ven-payment-gateway", initial_probability=0.20), dict(node="ven-sms-provider", initial_probability=0.25),
                  dict(node="ven-open-source-registries", initial_probability=0.10),
                  dict(node="api-erp-vendor-sync", initial_probability=0.20), dict(node="api-payment-gateway", initial_probability=0.15)],
    applicable_node_types=ALL_TYPES,
    transition_rules=[VSUP, SW_REV, ACC, MGMT, TRUST, API_REV, AUTH, DATA, HOST_UP, HOST_DOWN, API_FWD,
                      rule("net-lateral-internal", "network_connection",
                           src=["network_device", "infrastructure_asset", "application", "database", "endpoint_group"],
                           why="Once inside, lateral movement uses internal flows; vendor/API/cloud nodes themselves do not hop over the network")],
    preconditions=["Vendor/API credentials or code are attacker-controlled", "Relationship exists in the graph (no implicit access)"],
    required_permissions=["Vendor access/management edges need vendor credentials", "Vendor supply edges are limited to products the vendor supplies"],
    condition_probabilities=dict(vendor_credential=0.6, credential=0.2, admin_credential=0.1, server_compromise=0.8,
                                 api_credential=0.5, package_compromise=1.0),
    relevant_control_types=COMMON_CTRL, target_assets=TARGETS + ["api-payment-gateway"], potential_impact=IMPACT))

# ---------------- v1.1 scenarios: entry points added with the campus additions (all assumptions HYPOTHETICAL)
NET_INT = rule("net-lateral-internal", "network_connection",
               src=["network_device", "infrastructure_asset", "application", "database", "endpoint_group"],
               why="Once inside, lateral movement uses internal flows; vendor/API/cloud nodes themselves do not hop over the network")
SAP_TARGETS = TARGETS + ["app-sap", "db-sap"]
SAP_IMPACT = IMPACT + ["Tampering with fee records and published results in SAP"]

SC.append(dict(
    id="sc-lab-workstation", name="Compromised computer-lab workstation", category="internal_endpoint_compromise",
    description="Malware arrives on a shared lab PC (USB drive, downloaded tool, sponsor-lab software) in the CSE, ECE, Mechanical, Civil, "
                "Boeing or Samsung labs. Lab PCs are domain-joined and managed, so the attacker inherits a managed endpoint's access.",
    mitre_techniques=["T1091 Replication Through Removable Media", "T1204 User Execution", "T1021 Remote Services", "T1078 Valid Accounts"],
    entry_points=[dict(node="lab-ep-cse", initial_probability=0.35), dict(node="lab-ep-ece", initial_probability=0.3),
                  dict(node="lab-ep-mech", initial_probability=0.25), dict(node="lab-ep-civil", initial_probability=0.25),
                  dict(node="lab-ep-boeing", initial_probability=0.2, rationale="sponsor lab, smaller and better supervised"),
                  dict(node="lab-ep-samsung", initial_probability=0.25, rationale="sponsor lab with vendor-provided tooling")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Attacker code runs on a lab workstation group", "Network reachability from the labs zone to the target"],
    required_permissions=["Access edges need >= read permission and the lab user's credentials"],
    condition_probabilities=dict(credential=0.6, admin_credential=0.1, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL + ["endpoint_isolation"], target_assets=SAP_TARGETS, potential_impact=SAP_IMPACT))

SC.append(dict(
    id="sc-iot-device", name="Compromised campus IoT device", category="iot_compromise",
    description="A hostel biometric terminal (default admin credentials) or a rooftop solar inverter data logger (unauthenticated web "
                "interface) is taken over and used as a foothold on the flat building network. These devices are unmanaged and rarely patched.",
    mitre_techniques=["T1078.001 Default Accounts", "T1190 Exploit Public-Facing Application", "T1210 Exploitation of Remote Services",
                      "T1021 Remote Services"],
    entry_points=[dict(node="iot-hostel-biometric", initial_probability=0.5, rationale="default credentials (hypothetical SYN-2026-0013)"),
                  dict(node="iot-solar-inverters", initial_probability=0.35, rationale="unauthenticated logger UI (hypothetical SYN-2026-0014)")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[NET, ACC, AUTH, DATA, MGMT, TRUST, HOST_UP, HOST_DOWN, API_FWD],
    preconditions=["Device reachable by the attacker (hostel/academic network)", "Device credentials stored on the device are usable"],
    required_permissions=["The biometric terminal's upload credential gives write access to the Hostel Management System"],
    condition_probabilities=dict(device_credential=0.9, credential=0.2, admin_credential=0.05, server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL + ["endpoint_isolation"],
    target_assets=SAP_TARGETS + ["app-hostel-mgmt", "db-hostel"], potential_impact=SAP_IMPACT + ["Theft of hostel residents' fingerprint templates"]))

SC.append(dict(
    id="sc-iot-vendor-cloud", name="Compromised IoT vendor cloud (bus tracking / solar monitoring)", category="third_party_compromise",
    description="The vendor cloud behind the bus GPS tracking or the solar monitoring portal is compromised. The solar cloud can push "
                "settings/firmware to the inverters on campus; the bus-tracking widget runs inside the college website.",
    mitre_techniques=["T1199 Trusted Relationship", "T1195.002 Compromise Software Supply Chain", "T1189 Drive-by Compromise"],
    entry_points=[dict(node="cld-solar-monitoring", initial_probability=0.3, rationale="remote firmware/settings channel"),
                  dict(node="cld-bus-tracking", initial_probability=0.3, rationale="third-party script embedded in the website")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[TRUST, ACC, MGMT, AUTH, DATA, HOST_UP, HOST_DOWN, API_FWD, API_REV, NET_INT],
    preconditions=["Vendor cloud is attacker-controlled", "Relationship exists in the graph (no implicit access)"],
    required_permissions=["Only the vendor cloud's explicit trust relationships are usable"],
    condition_probabilities=dict(vendor_credential=0.6, device_credential=0.9, credential=0.2, admin_credential=0.05,
                                 server_compromise=0.8, api_credential=0.3),
    relevant_control_types=COMMON_CTRL + ["communication_block"], target_assets=SAP_TARGETS + ["app-website"], potential_impact=SAP_IMPACT))

SC.append(dict(
    id="sc-assessment-platform", name="Compromised online assessment platform (QuiKLRN)", category="third_party_compromise",
    description="The SaaS assessment platform is compromised (or a tenant admin account is taken over). SAP imports marks from it, so "
                "tampered marks flow into results; from SAP the attacker can reach its database and identity services.",
    mitre_techniques=["T1199 Trusted Relationship", "T1565.001 Stored Data Manipulation", "T1078.004 Cloud Accounts"],
    entry_points=[dict(node="cld-quiklrn", initial_probability=0.35)],
    applicable_node_types=ALL_TYPES,
    transition_rules=[TRUST, ACC, MGMT, AUTH, DATA, HOST_UP, HOST_DOWN, API_FWD, API_REV, NET_INT],
    preconditions=["Platform or tenant admin is attacker-controlled", "SAP keeps importing marks without independent review"],
    required_permissions=["Only the platform's explicit trust/integration relationships are usable"],
    condition_probabilities=dict(credential=0.2, admin_credential=0.05, server_compromise=0.8, api_credential=0.4),
    relevant_control_types=COMMON_CTRL + ["communication_block"], target_assets=SAP_TARGETS,
    potential_impact=SAP_IMPACT + ["Altered assessment marks and published results"]))

SC.append(dict(
    id="sc-bank-fee-api", name="Compromised on-campus bank systems (Kotak)", category="third_party_compromise",
    description="Kotak-side systems are compromised: the fee-collection API (forged payment confirmations into SAP), the fee payment page "
                "students are redirected to (malicious script / credential capture), the corporate banking portal used by the finance office "
                "(malicious statements/files), or the branch terminals, ATM and card machines that sit on the college network.",
    mitre_techniques=["T1199 Trusted Relationship", "T1565.002 Transmitted Data Manipulation", "T1189 Drive-by Compromise",
                      "T1195 Supply Chain Compromise", "T1021 Remote Services"],
    entry_points=[dict(node="api-kotak-fees", initial_probability=0.2),
                  dict(node="cld-kotak-payment-page", initial_probability=0.15, rationale="internet-facing page, many users"),
                  dict(node="cld-kotak-corporate-banking", initial_probability=0.1),
                  dict(node="bnk-branch-devices", initial_probability=0.2, rationale="ATM/card terminals often run dated, rarely patched OS"),
                  dict(node="ven-kotak-bank", initial_probability=0.1, rationale="bank-side compromise is rarer")],
    applicable_node_types=ALL_TYPES,
    transition_rules=[VSUP, API_REV, TRUST, ACC, MGMT, AUTH, DATA, HOST_UP, HOST_DOWN, API_FWD, NET_INT],
    preconditions=["A Kotak-side system or its credentials are attacker-controlled",
                   "SAP trusts the API's payment responses; students/finance staff trust the bank's pages and files"],
    required_permissions=["Only the modelled bank relationships are usable; the branch devices reach campus over the college network"],
    condition_probabilities=dict(vendor_credential=0.5, credential=0.3, admin_credential=0.05, server_compromise=0.8, api_credential=0.5),
    relevant_control_types=COMMON_CTRL + ["communication_block"],
    target_assets=SAP_TARGETS + ["api-kotak-fees", "cld-kotak-corporate-banking"],
    potential_impact=SAP_IMPACT + ["Forged fee-payment confirmations", "Fraudulent transfers from the college's bank account",
                                   "Theft of students' payment credentials"]))

(OUT / "scenarios.json").write_text(json.dumps(SC, indent=1) + "\n", encoding="utf-8")
print(len(SC), "scenarios written")
