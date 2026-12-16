"""One-off authoring helper: emits the synthetic campus JSON fixtures (HYPOTHETICAL data)."""
import json, sys
from pathlib import Path
OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)

ZONES = [
 ("z-external","External Internet",0,"external","Untrusted public internet and ISPs"),
 ("z-perimeter","Perimeter",1,"perimeter","Edge router, perimeter firewall, WAF, VPN gateway, IDS/IPS"),
 ("z-core","Core Network",4,"internal","Core switching and inter-zone firewall"),
 ("z-student","Student Network",1,"internal","Student Wi-Fi and hostel/academic access; semi-trusted user devices"),
 ("z-guest","Guest Network",0,"internal","Visitor Wi-Fi, internet-only by design"),
 ("z-labs","Computer Labs",2,"internal","Departmental computer laboratories"),
 ("z-faculty","Faculty Network",3,"internal","Faculty and research devices"),
 ("z-admin","Administration & Finance",4,"internal","Administrative offices, finance, exam cell, IT admin"),
 ("z-dmz","DMZ / Public Application Layer",2,"dmz","Internet- and campus-facing web applications"),
 ("z-apps","Internal Application Tier",4,"internal","Internal business applications (ERP, finance, exam)"),
 ("z-services","Core Services & Databases",5,"internal","Identity, DNS/DHCP, backup, SIEM, virtualization, databases"),
 ("z-vendor","Third-Party Vendors & APIs",1,"third_party","External vendors and externally hosted APIs"),
 ("z-cloud","Cloud Services",2,"third_party","Externally hosted SaaS / cloud platforms"),
 ("z-software","Software Supply Chain",2,"software","Third-party software packages (SBOM components)"),
 ("z-iot","Campus IoT & Building Systems",1,"internal","Bus GPS trackers, hostel biometric devices, rooftop solar inverters: embedded, rarely patched devices"),
 ("z-bank","On-campus Bank Branch",2,"internal","Kotak branch terminals, ATM and card machines connected to the college network; managed by the bank"),
]
NODES=[]
def N(id,name,type,subtype,zone,crit,desc="",vulns=None,purl=None,version=None,eco=None,**attrs):
    NODES.append(dict(id=id,name=name,type=type,subtype=subtype,zone=zone,criticality=crit,description=desc or name,
        attributes=attrs,vulnerabilities=vulns or [],purl=purl,version=version,ecosystem=eco,synthetic=True))
def V(id,title,cvss,exploit,patch=True,aff=None):
    return dict(id=id,title=title,cvss=cvss,exploit_available=exploit,patch_available=patch,affected_versions=aff,
                description="HYPOTHETICAL vulnerability record for simulation input; not a real CVE.")

# ---- external & perimeter (8)
N("ext-internet","Public Internet","external_network","internet","z-external",1)
N("ext-isp-primary","Primary ISP Uplink","external_network","isp","z-external",4)
N("ext-isp-secondary","Secondary ISP Uplink","external_network","isp","z-external",3)
N("per-edge-router","Edge Router","network_device","router","z-perimeter",5)
N("per-perimeter-firewall","Perimeter Firewall","network_device","firewall","z-perimeter",5,stateful=True)
N("per-ids-ips","IDS/IPS Sensor","network_device","ids_ips","z-perimeter",3,mode="passive_mirror")
N("per-vpn-gateway","Remote-Access VPN Gateway","network_device","vpn_gateway","z-perimeter",4,
  vulns=[V("SYN-2026-0009","Pre-auth flaw in VPN appliance firmware (hypothetical)",9.1,True)],internet_facing=True,auth_method="password_only")
N("per-waf","Web Application Firewall","network_device","waf","z-perimeter",4)
# ---- core (6)
N("core-sw-a","Core Switch A (user side)","network_device","core_switch","z-core",5)
N("core-sw-b","Core Switch B (server side)","network_device","core_switch","z-core",5)
N("core-internal-firewall","Internal Inter-Zone Firewall","network_device","firewall","z-core",5,stateful=True)
N("core-dist-hostel","Hostel Distribution Switch","network_device","distribution_switch","z-core",3)
N("core-dist-academic","Academic Block Distribution Switch","network_device","distribution_switch","z-core",4)
N("core-dist-admin","Admin Block Distribution Switch","network_device","distribution_switch","z-core",4)
# ---- student (6)
N("stu-wlc","Wireless LAN Controller","network_device","wlc","z-student",4)
N("stu-ap-hostel","Hostel Access Point Group","network_device","access_point_group","z-student",2)
N("stu-ap-academic","Academic Block Access Point Group","network_device","access_point_group","z-student",2)
N("stu-ep-laptops","Student Laptops","endpoint_group","student_device","z-student",2,device_count=2400,managed=False,os="mixed")
N("stu-ep-mobiles","Student Mobile Devices","endpoint_group","student_device","z-student",1,device_count=3200,managed=False,os="mobile")
N("stu-ep-byod","Student BYOD (unpatched/legacy)","endpoint_group","student_device","z-student",2,
  vulns=[V("SYN-2026-0012","Unpatched legacy OS on student BYOD devices (hypothetical)",6.8,True)],device_count=600,managed=False,os="legacy")
# ---- guest (4)
N("gst-ap","Guest Access Point Group","network_device","access_point_group","z-guest",1)
N("gst-nat-gateway","Guest NAT / Internet Gateway","network_device","gateway","z-guest",2)
N("gst-ep-devices","Guest Devices","endpoint_group","guest_device","z-guest",1,device_count=500,managed=False)
N("gst-captive-portal","Guest Captive Portal","application","captive_portal","z-guest",1)
# ---- labs (8)
N("lab-switch","Computer Labs Switch Stack","network_device","access_switch","z-labs",3)
for k,(n,c) in {"cse":("CSE",250),"ece":("ECE",200),"mech":("Mechanical",120),"civil":("Civil",100)}.items():
    N(f"lab-ep-{k}",f"{n} Lab Workstations","endpoint_group","lab_workstation","z-labs",3,device_count=c,managed=True,os="mixed")
N("lab-fileserver","Lab File Server","infrastructure_asset","file_server","z-labs",3)
N("lab-license-server","Engineering Software License Server","infrastructure_asset","license_server","z-labs",3,
  vulns=[V("SYN-2026-0011","License manager remote code execution flaw (hypothetical)",7.8,False)])
N("lab-deploy-server","Lab Image Deployment Server","infrastructure_asset","deployment_server","z-labs",3)
# ---- faculty (6)
N("fac-switch","Faculty Block Switch Stack","network_device","access_switch","z-faculty",3)
N("fac-ep-laptops","Faculty Laptops","endpoint_group","faculty_device","z-faculty",3,device_count=450,managed=True)
N("fac-ep-desktops","Faculty/Department Desktops","endpoint_group","faculty_device","z-faculty",3,device_count=300,managed=True)
N("fac-ep-hod","HoD & Dean Workstations","endpoint_group","faculty_device","z-faculty",4,device_count=25,managed=True)
N("fac-ep-research","Research Workstations","endpoint_group","faculty_device","z-faculty",3,device_count=80,managed=True)
N("fac-fileshare","Faculty File Share","infrastructure_asset","file_server","z-faculty",3)
# ---- admin (9)
N("adm-switch","Admin Block Switch Stack","network_device","access_switch","z-admin",4)
N("adm-ep-office","Administrative Office Workstations","endpoint_group","admin_device","z-admin",3,device_count=60,managed=True)
N("adm-ep-finance","Finance Office Workstations","endpoint_group","admin_device","z-admin",5,device_count=15,managed=True)
N("adm-ep-exam-cell","Exam Cell Workstations","endpoint_group","admin_device","z-admin",5,device_count=12,managed=True)
N("adm-ep-registrar","Registrar Workstations","endpoint_group","admin_device","z-admin",4,device_count=10,managed=True)
N("adm-ep-hr","HR Workstations","endpoint_group","admin_device","z-admin",4,device_count=8,managed=True)
N("adm-ep-principal","Principal & Management Office Devices","endpoint_group","admin_device","z-admin",4,device_count=10,managed=True)
N("adm-ep-it-admin","IT Administrator Workstations (privileged)","endpoint_group","privileged_admin_device","z-admin",5,device_count=6,managed=True,privileged=True)
N("adm-fileserver","Administration File Server","infrastructure_asset","file_server","z-admin",4)
# ---- DMZ (9)
N("dmz-switch","DMZ Switch","network_device","access_switch","z-dmz",4)
N("dmz-reverse-proxy","Reverse Proxy / Load Balancer","infrastructure_asset","reverse_proxy","z-dmz",4)
N("app-website","College Public Website","application","web_cms","z-dmz",2,
  vulns=[V("SYN-2026-0010","CMS plugin injection flaw (hypothetical)",8.8,True)],internet_facing=True,auth_required=False,data_classification="public")
N("app-student-portal","Student Portal","application","web_portal","z-dmz",4,internet_facing=True,auth_required=True,data_classification="confidential")
N("app-lms","Learning Management System (LMS)","application","lms","z-dmz",4,internet_facing=True,auth_required=True,data_classification="internal")
N("app-faculty-portal","Faculty Portal","application","web_portal","z-dmz",4,internet_facing=True,auth_required=True,data_classification="confidential")
N("app-mail-gateway","Mail Gateway","application","mail_gateway","z-dmz",3,internet_facing=True,auth_required=False)
N("app-admission-portal","Admission Portal","application","web_portal","z-dmz",3,internet_facing=True,auth_required=True,data_classification="confidential")
N("app-library","Library Management / OPAC","application","library_system","z-dmz",2,internet_facing=True,auth_required=True,data_classification="internal")
# ---- internal apps (4)
N("app-erp","College ERP","application","erp","z-apps",5,auth_required=True,data_classification="restricted")
N("app-finance","Finance & Accounting Application","application","finance","z-apps",5,auth_required=True,data_classification="restricted")
N("app-exam-mgmt","Examination Management System","application","exam_system","z-apps",5,auth_required=True,data_classification="restricted")
N("app-hostel-mgmt","Hostel Management System","application","hostel_system","z-apps",2,auth_required=True,data_classification="internal")
# ---- services (8)
N("svc-ad","Directory Service (Active Directory-style)","infrastructure_asset","directory_service","z-services",5)
N("svc-sso-idp","Single Sign-On Identity Provider","infrastructure_asset","identity_provider","z-services",5)
N("svc-radius","RADIUS / Network Access Authentication","infrastructure_asset","radius","z-services",4)
N("svc-dns-dhcp","DNS / DHCP Services","infrastructure_asset","dns_dhcp","z-services",5)
N("svc-backup","Backup Server","infrastructure_asset","backup","z-services",4)
N("svc-siem","SIEM / Log Collector","infrastructure_asset","siem","z-services",3)
N("svc-vm-cluster","Virtualization Cluster","infrastructure_asset","virtualization","z-services",5,note="shared-fate host for many applications")
N("svc-patch-mgmt","Patch / Software Distribution Server","infrastructure_asset","patch_management","z-services",4)
# ---- databases (9)
for id,n,c,eng,cl in [("db-student-records","Student Records Database",5,"relational","restricted"),("db-lms","LMS Database",4,"relational","internal"),
  ("db-erp","ERP Database",5,"relational","restricted"),("db-finance","Finance Database",5,"relational","restricted"),
  ("db-exam","Examination Database",5,"relational","restricted"),("db-library","Library Database",2,"relational","internal"),
  ("db-admission","Admission Database",4,"relational","confidential"),("db-identity","Identity Store Database",5,"directory","restricted"),
  ("db-hostel","Hostel Database",2,"relational","internal")]:
    N(id,n,"database","dbms","z-services",c,engine=eng,data_classification=cl)
# ---- vendors (6), APIs (5), cloud (4)
N("ven-erp","ERP Software Vendor","vendor","software_vendor","z-vendor",4,access_level="remote_support")
N("ven-payment-gateway","Payment Gateway Provider","vendor","payment_provider","z-vendor",5)
N("ven-managed-it","Managed IT / Network Support Vendor","vendor","msp","z-vendor",4,access_level="privileged_remote")
N("ven-library-saas","Library Software Vendor","vendor","software_vendor","z-vendor",2)
N("ven-sms-provider","SMS / OTP Provider","vendor","messaging_provider","z-vendor",3)
N("ven-open-source-registries","Open-Source Package Registries / Maintainers","vendor","package_registry","z-vendor",4)
N("api-payment-gateway","Payment Gateway API","api","payment_api","z-vendor",5,auth_method="api_key",protocol="https")
N("api-sms-gateway","SMS / OTP Gateway API","api","messaging_api","z-vendor",3,auth_method="api_key",protocol="https")
N("api-erp-vendor-sync","ERP Vendor Sync / Licensing API","api","vendor_sync_api","z-vendor",3,auth_method="shared_secret",protocol="https")
N("api-scholarship-portal","Government Scholarship Portal API (hypothetical)","api","government_api","z-vendor",3,auth_method="client_certificate",protocol="https")
N("api-cloud-email","Cloud Email Provider API","api","email_api","z-cloud",3,auth_method="oauth2",protocol="https")
N("cld-email-suite","Cloud Email & Collaboration Suite","cloud_service","saas","z-cloud",4)
N("cld-backup-storage","Cloud Backup Object Storage","cloud_service","object_storage","z-cloud",4)
N("cld-video-conferencing","Cloud Video Conferencing","cloud_service","saas","z-cloud",2)
N("cld-content-cdn","Cloud Content Delivery Network","cloud_service","cdn","z-cloud",3)
# ---- software packages (15)
PK=[("log4j-core","pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","2.14.1","maven",V("SYN-2026-0001","Remote code execution via log message lookup (hypothetical)",9.8,True,True,"<2.17.0")),
 ("jackson-databind","pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8","2.9.8","maven",V("SYN-2026-0002","Unsafe deserialization (hypothetical)",7.5,False)),
 ("spring-web","pkg:maven/org.springframework/spring-web@5.3.10","5.3.10","maven",None),
 ("tomcat-embed","pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@9.0.40","9.0.40","maven",None),
 ("mysql-connector","pkg:maven/mysql/mysql-connector-java@8.0.28","8.0.28","maven",None),
 ("openssl","pkg:generic/openssl@1.1.1k","1.1.1k","generic",V("SYN-2026-0005","TLS library memory-safety flaw (hypothetical)",7.4,False)),
 ("django","pkg:pypi/django@3.2.4","3.2.4","pypi",None),
 ("requests","pkg:pypi/requests@2.25.0","2.25.0","pypi",None),
 ("urllib3","pkg:pypi/urllib3@1.26.4","1.26.4","pypi",V("SYN-2026-0007","HTTP client request handling flaw (hypothetical)",5.3,False)),
 ("lodash","pkg:npm/lodash@4.17.15","4.17.15","npm",V("SYN-2026-0006","Prototype pollution (hypothetical)",7.2,True)),
 ("express","pkg:npm/express@4.17.1","4.17.1","npm",None),
 ("moodle-plugin-quiz","pkg:composer/vendor-plugin/quiz-extension@3.1.0","3.1.0","composer",V("SYN-2026-0008","Plugin privilege-escalation flaw (hypothetical)",8.1,True)),
 ("pillow","pkg:pypi/pillow@8.2.0","8.2.0","pypi",V("SYN-2026-0004","Image parsing memory flaw (hypothetical)",6.5,False)),
 ("commons-text","pkg:maven/org.apache.commons/commons-text@1.8","1.8","maven",V("SYN-2026-0003","String interpolation code execution (hypothetical)",9.0,True)),
 ("lab-simulation-toolkit","pkg:generic/lab-simulation-toolkit@2021.2","2021.2","generic",None)]
for n,purl,ver,eco,v in PK:
    N(f"pkg-{n}",f"{n} {ver}","software_dependency","package","z-software",3,vulns=[v] if v else None,purl=purl,version=ver,eco=eco)

# ---- campus additions (v1.1): systems named by the project team; attributes, counts and vulnerabilities are HYPOTHETICAL
N("lab-ep-boeing","Boeing Lab Workstations","endpoint_group","lab_workstation","z-labs",3,device_count=40,managed=True,os="mixed",sponsor="Boeing")
N("lab-ep-samsung","Samsung Lab Workstations","endpoint_group","lab_workstation","z-labs",3,device_count=60,managed=True,os="mixed",sponsor="Samsung")
N("iot-hostel-biometric","Hostel Biometric Attendance Devices","endpoint_group","biometric_terminal","z-iot",3,
  vulns=[V("SYN-2026-0013","Default admin credentials on biometric terminals (hypothetical)",8.1,True)],
  device_count=20,managed=False,data_classification="restricted",note="stores fingerprint templates")
N("iot-bus-gps","Campus Bus GPS Trackers","endpoint_group","gps_tracker","z-iot",2,device_count=30,managed=False,connectivity="cellular")
N("iot-solar-inverters","Rooftop Solar Inverters & Data Logger","infrastructure_asset","solar_inverter_gateway","z-iot",3,
  vulns=[V("SYN-2026-0014","Unauthenticated web interface on inverter data logger (hypothetical)",7.5,True)],managed=False)
N("cld-bus-tracking","Bus GPS Tracking Platform (vendor cloud)","cloud_service","saas","z-cloud",2)
N("cld-solar-monitoring","Solar Monitoring Portal (vendor cloud)","cloud_service","saas","z-cloud",2)
N("cld-quiklrn","QuiKLRN Online Assessment Platform","cloud_service","saas","z-cloud",4,data_classification="confidential")
N("app-sap","SAP (Fees, Results & Student Finance)","application","erp","z-apps",5,auth_required=True,data_classification="restricted")
N("db-sap","SAP Database (fees & results)","database","dbms","z-services",5,engine="relational",data_classification="restricted")
N("ven-kotak-bank","Kotak Mahindra Bank (on-campus branch)","vendor","bank","z-vendor",4,
  note="branch network assumed separate from the campus LAN; integrates through the fee-payment API")
N("api-kotak-fees","Kotak Bank Fee Collection API","api","payment_api","z-vendor",5,auth_method="api_key",protocol="https")
N("cld-kotak-payment-page","Kotak Fee Payment Page","cloud_service","payment_page","z-cloud",4,
  note="students are redirected here from the student portal / SAP to pay fees")
N("cld-kotak-corporate-banking","Kotak Corporate Banking Portal","cloud_service","corporate_banking","z-cloud",5,
  data_classification="restricted",note="used by the finance office for collections, statements and payments")
N("bnk-branch-devices","Kotak Branch Terminals, ATM & Card Machines","endpoint_group","bank_branch_device","z-bank",4,
  device_count=8,managed=False,os="vendor-managed",note="bank-managed devices on the college network (assumed: admin block)")

nodes_by_id={n["id"]:n for n in NODES}; assert len(nodes_by_id)==len(NODES)

# ---------------- relationships
REL=[]
BASE={"network_connection":0.30,"access":0.40,"authentication":0.35,"data_access":0.45,"hosted_on":0.50,"service_dependency":None,
      "trust":0.45,"software_dependency":0.30,"vendor_supplies":0.10,"api_integration":0.25,"management":0.60}
PERM={"none":1.0,"read":0.6,"write":0.9,"execute":0.9,"admin":1.2}
IDS=set()
def R(t,a,b,desc="",perm="none",trust=0,req=None,ess=False,scope=None,proto=None,port=None,p="auto",**attrs):
    assert a in nodes_by_id and b in nodes_by_id,(a,b)
    rid=f"{t[:4]}__{a}__{b}"
    if rid in IDS: return
    IDS.add(rid)
    if p=="auto":
        base=BASE[t]
        if base is not None:
            if t=="network_connection":
                base=0.45 if nodes_by_id[a]["zone"]==nodes_by_id[b]["zone"] else 0.15
            p=round(min(0.95,base*PERM[perm]),3)
        else: p=None
    REL.append(dict(id=rid,source=a,target=b,type=t,description=desc,protocol=proto,port=port,permission=perm,trust_level=trust,
        requires=req or [],essential=ess,dependency_scope=scope,assumed_propagation_probability=p,attributes=attrs))
def link(a,b,**k): R("network_connection",a,b,"physical/logical link",**k); R("network_connection",b,a,"physical/logical link (return direction)",**k)
def flow(a,b,desc="one-way permitted flow",**k): R("network_connection",a,b,desc,**k)

# topology
link("ext-internet","ext-isp-primary"); link("ext-internet","ext-isp-secondary")
link("ext-isp-primary","per-edge-router"); link("ext-isp-secondary","per-edge-router")
link("per-edge-router","per-perimeter-firewall")
flow("per-perimeter-firewall","per-waf",desc="published web traffic",proto="tcp",port=443)
flow("per-perimeter-firewall","per-vpn-gateway",desc="inbound VPN",proto="udp",port=4500)
flow("per-perimeter-firewall","per-ids-ips",desc="traffic mirror (passive)")
flow("per-vpn-gateway","core-sw-a",desc="authenticated VPN users enter core")
flow("core-sw-a","per-perimeter-firewall",desc="egress to internet",proto="tcp")
link("per-waf","dmz-switch")
link("core-sw-a","core-internal-firewall"); link("core-internal-firewall","core-sw-b"); link("core-internal-firewall","dmz-switch")
for d in ("core-dist-hostel","core-dist-academic","core-dist-admin"): link(d,"core-sw-a")
link("stu-wlc","core-dist-hostel"); link("stu-wlc","core-dist-academic")
for ap in ("stu-ap-hostel","stu-ap-academic"):
    link(ap,"stu-wlc")
    for e in ("stu-ep-laptops","stu-ep-mobiles","stu-ep-byod"): link(e,ap)
link("gst-ap","gst-nat-gateway"); link("gst-ep-devices","gst-ap"); link("gst-captive-portal","gst-nat-gateway"); link("gst-nat-gateway","per-perimeter-firewall")
link("lab-switch","core-dist-academic")
for n in ("lab-ep-cse","lab-ep-ece","lab-ep-mech","lab-ep-civil","lab-fileserver","lab-license-server","lab-deploy-server"): link(n,"lab-switch")
link("fac-switch","core-dist-academic")
for n in ("fac-ep-laptops","fac-ep-desktops","fac-ep-hod","fac-ep-research","fac-fileshare"): link(n,"fac-switch")
link("adm-switch","core-dist-admin")
for n in ("adm-ep-office","adm-ep-finance","adm-ep-exam-cell","adm-ep-registrar","adm-ep-hr","adm-ep-principal","adm-ep-it-admin","adm-fileserver"): link(n,"adm-switch")
link("dmz-reverse-proxy","dmz-switch")
for n in ("app-website","app-student-portal","app-lms","app-faculty-portal","app-mail-gateway","app-admission-portal","app-library"): link(n,"dmz-switch")
for n in [n["id"] for n in NODES if n["zone"] in ("z-apps","z-services")]: link(n,"core-sw-b")
for n in [n["id"] for n in NODES if n["zone"] in ("z-vendor","z-cloud")]: link(n,"ext-internet")

# access (logical authorization)
for e in ("stu-ep-laptops","stu-ep-mobiles","stu-ep-byod"):
    R("access",e,"app-student-portal","student login","read",trust=2,req=["credential"],ess=True)
    R("access",e,"app-lms","student LMS use","write",trust=2,req=["credential"],ess=True)
    R("access",e,"app-library","library OPAC","read",trust=1,req=["credential"])
    R("access",e,"cld-email-suite","student email","write",trust=2,req=["credential"])
for e in ("fac-ep-laptops","fac-ep-desktops","fac-ep-hod"):
    R("access",e,"app-faculty-portal","faculty portal","write",trust=3,req=["credential"],ess=True)
    R("access",e,"app-lms","course management","write",trust=3,req=["credential"],ess=True)
    R("access",e,"app-library","library","read",trust=2,req=["credential"])
    R("access",e,"cld-email-suite","staff email","write",trust=3,req=["credential"])
    R("access",e,"fac-fileshare","department share","write",trust=3,req=["credential"])
R("access","fac-ep-laptops","per-vpn-gateway","faculty remote access","write",trust=3,req=["credential"])
R("access","fac-ep-hod","app-erp","approvals","read",trust=3,req=["credential"])
R("access","fac-ep-research","fac-fileshare","research data","write",trust=3,req=["credential"])
R("access","fac-ep-research","cld-backup-storage","research archive","write",trust=2,req=["credential"])
R("access","adm-ep-office","app-erp","office admin","write",trust=4,req=["credential"],ess=True)
R("access","adm-ep-registrar","app-erp","registrar","write",trust=4,req=["credential"],ess=True)
R("access","adm-ep-registrar","app-admission-portal","admissions admin","admin",trust=4,req=["credential"])
R("access","adm-ep-hr","app-erp","HR module","write",trust=4,req=["credential"],ess=True)
R("access","adm-ep-principal","app-erp","management reports","read",trust=4,req=["credential"])
R("access","adm-ep-finance","app-finance","finance operations","write",trust=5,req=["credential"],ess=True)
R("access","adm-ep-finance","app-erp","finance module","read",trust=4,req=["credential"])
R("access","adm-ep-exam-cell","app-exam-mgmt","exam operations","write",trust=5,req=["credential"],ess=True)
for e in ("adm-ep-office","adm-ep-finance","adm-ep-exam-cell","adm-ep-registrar","adm-ep-hr","adm-ep-principal"):
    R("access",e,"adm-fileserver","admin share","write",trust=4,req=["credential"])
    R("access",e,"cld-email-suite","staff email","write",trust=3,req=["credential"])
R("access","gst-ep-devices","gst-captive-portal","guest login","read",trust=0)
for k in ("cse","ece","mech","civil"):
    R("access",f"lab-ep-{k}","lab-fileserver","lab storage","write",trust=2,req=["credential"],ess=True)
    R("access",f"lab-ep-{k}","lab-license-server","license checkout","execute",trust=2,ess=True)
    R("access",f"lab-ep-{k}","lab-deploy-server","image pull","read",trust=2)
    R("access",f"lab-ep-{k}","app-lms","lab coursework","write",trust=2,req=["credential"])
R("access","stu-ep-laptops","per-vpn-gateway","student remote access","read",trust=1,req=["credential"])
R("access","ven-managed-it","per-vpn-gateway","vendor remote access","admin",trust=3,req=["vendor_credential"])
R("access","ven-erp","per-vpn-gateway","vendor remote support","write",trust=3,req=["vendor_credential"])

# management
for t in ("core-sw-a","core-sw-b","core-internal-firewall","per-perimeter-firewall","per-vpn-gateway","svc-ad","svc-vm-cluster",
          "svc-backup","svc-patch-mgmt","svc-siem","svc-dns-dhcp","dmz-reverse-proxy","svc-sso-idp","stu-wlc"):
    R("management","adm-ep-it-admin",t,"IT administration","admin",trust=5,req=["admin_credential"])
R("management","ven-managed-it","adm-ep-it-admin","MSP remote session to admin workstations","admin",trust=3,req=["vendor_credential"])
R("management","ven-managed-it","svc-vm-cluster","MSP managed virtualization","admin",trust=3,req=["vendor_credential"])
R("management","ven-managed-it","core-internal-firewall","MSP firewall management","admin",trust=3,req=["vendor_credential"])
R("management","ven-erp","app-erp","vendor remote support","admin",trust=3,req=["vendor_credential"])
R("management","ven-library-saas","app-library","vendor remote support","admin",trust=2,req=["vendor_credential"])
DOMAIN_EPS=("fac-ep-laptops","fac-ep-desktops","fac-ep-hod","fac-ep-research","adm-ep-office","adm-ep-finance","adm-ep-exam-cell",
          "adm-ep-registrar","adm-ep-hr","adm-ep-principal","adm-ep-it-admin","lab-ep-cse","lab-ep-ece","lab-ep-mech","lab-ep-civil")
for t in DOMAIN_EPS:
    R("management","svc-patch-mgmt",t,"patch/software push","execute",trust=4,req=["server_compromise"])
for k in ("cse","ece","mech","civil"): R("management","lab-deploy-server",f"lab-ep-{k}","image deployment","admin",trust=4,req=["server_compromise"])

# trust
for t in DOMAIN_EPS+("svc-patch-mgmt",):
    R("trust","svc-ad",t,"domain membership / GPO / credential trust",trust=4)
R("trust","adm-ep-it-admin","svc-ad","privileged credentials cached on admin hosts",trust=5)
R("trust","svc-ad","svc-sso-idp","directory federation",trust=5)
R("trust","svc-sso-idp","cld-email-suite","SAML federation",trust=4)
R("trust","svc-sso-idp","cld-video-conferencing","SAML federation",trust=3)
for a,tr in [("app-lms",4),("app-student-portal",4),("app-faculty-portal",4),("app-erp",5),("app-finance",5),("app-exam-mgmt",5)]:
    R("trust","svc-sso-idp",a,"SSO assertion trust",trust=tr)
R("trust","svc-backup","cld-backup-storage","backup credentials for cloud storage",trust=4)
R("trust","ven-erp","api-erp-vendor-sync","vendor controls sync endpoint",trust=3)

# authentication (essential identity dependencies)
for a in ("app-student-portal","app-lms","app-faculty-portal","app-admission-portal","app-library","app-erp","app-finance","app-exam-mgmt","app-hostel-mgmt"):
    R("authentication",a,"svc-sso-idp","application login via SSO","read",trust=4,ess=True,proto="https",port=443)
R("authentication","svc-sso-idp","svc-ad","directory lookups","read",trust=5,ess=True,proto="ldaps",port=636)
R("authentication","svc-radius","svc-ad","wireless/network auth lookups","read",trust=5,ess=True)
R("authentication","stu-wlc","svc-radius","802.1X student Wi-Fi","read",trust=3,ess=True,proto="radius",port=1812)
R("authentication","per-vpn-gateway","svc-sso-idp","VPN user authentication","read",trust=4,ess=True)
for t in DOMAIN_EPS:
    R("authentication",t,"svc-ad","domain logon","read",trust=4,proto="kerberos",port=88)

# data access
for a,d,ess,perm in [("app-student-portal","db-student-records",True,"write"),("app-lms","db-lms",True,"write"),("app-faculty-portal","db-student-records",True,"write"),
    ("app-erp","db-erp",True,"write"),("app-erp","db-student-records",False,"read"),("app-finance","db-finance",True,"write"),
    ("app-finance","db-erp",False,"read"),("app-exam-mgmt","db-exam",True,"write"),("app-exam-mgmt","db-student-records",False,"read"),
    ("app-library","db-library",True,"write"),("app-admission-portal","db-admission",True,"write"),("app-hostel-mgmt","db-hostel",True,"write"),
    ("svc-sso-idp","db-identity",True,"write"),("app-student-portal","db-exam",False,"read"),("app-admission-portal","db-student-records",False,"write")]:
    R("data_access",a,d,"application data store",perm,trust=4,ess=ess,proto="tcp",port=3306)
for t in ("db-student-records","db-lms","db-erp","db-finance","db-exam","db-library","db-admission","db-identity","db-hostel","lab-fileserver","fac-fileshare","adm-fileserver"):
    R("data_access","svc-backup",t,"backup read access","read",trust=4,req=["server_compromise"])
R("data_access","svc-backup","cld-backup-storage","offsite backup copy","write",trust=4)
flow("per-ids-ips","svc-siem","sensor log forwarding",proto="syslog",port=514)

# hosted_on (shared fate)
for a in ("app-website","app-student-portal","app-lms","app-faculty-portal","app-admission-portal","app-library","app-erp","app-finance",
          "app-exam-mgmt","app-hostel-mgmt","svc-sso-idp","dmz-reverse-proxy","app-mail-gateway"):
    R("hosted_on",a,"svc-vm-cluster","runs as virtual machine",trust=5)

# service dependencies
for a in ("app-student-portal","app-lms","app-faculty-portal","app-erp","app-finance","app-exam-mgmt","svc-sso-idp"):
    R("service_dependency",a,"svc-dns-dhcp","name resolution",ess=True)
R("service_dependency","app-lms","cld-video-conferencing","live classes")
R("service_dependency","app-lms","cld-content-cdn","course media delivery")
R("service_dependency","app-mail-gateway","cld-email-suite","mail relay")
R("service_dependency","api-cloud-email","cld-email-suite","API fronts mail suite")
for t in ("stu-ep-laptops","stu-ep-mobiles","stu-ep-byod")+DOMAIN_EPS:
    R("service_dependency",t,"svc-dns-dhcp","DNS/DHCP",ess=True)

# api integrations
for a,b,ess in [("app-finance","api-payment-gateway",True),("app-admission-portal","api-payment-gateway",True),("app-student-portal","api-sms-gateway",False),
    ("app-admission-portal","api-sms-gateway",False),("svc-sso-idp","api-sms-gateway",False),("app-finance","api-scholarship-portal",False),
    ("app-erp","api-erp-vendor-sync",True),("app-mail-gateway","api-cloud-email",True)]:
    R("api_integration",a,b,"outbound API call",trust=2,ess=ess,proto="https",port=443,req=["api_credential"])

# vendor supplies
for a,b in [("ven-erp","app-erp"),("ven-erp","api-erp-vendor-sync"),("ven-payment-gateway","api-payment-gateway"),("ven-sms-provider","api-sms-gateway"),
            ("ven-library-saas","app-library"),("ven-managed-it","svc-siem")]:
    R("vendor_supplies",a,b,"vendor supplies product/service")
for n,*_ in PK: R("vendor_supplies","ven-open-source-registries",f"pkg-{n}","registry/maintainers publish package")

# software dependencies (consumer -> package); transitive package -> package
D=[("app-erp","log4j-core"),("app-erp","spring-web"),("app-erp","mysql-connector"),("app-finance","log4j-core"),("app-finance","commons-text"),
 ("app-finance","jackson-databind"),("app-exam-mgmt","django"),("app-exam-mgmt","pillow"),("app-exam-mgmt","requests"),("app-lms","moodle-plugin-quiz"),
 ("app-lms","openssl"),("app-student-portal","express"),("app-student-portal","lodash"),("app-faculty-portal","express"),("app-faculty-portal","lodash"),
 ("app-website","lodash"),("app-admission-portal","django"),("app-admission-portal","requests"),("app-library","tomcat-embed"),("app-hostel-mgmt","django"),
 ("svc-sso-idp","openssl"),("svc-sso-idp","tomcat-embed"),("svc-sso-idp","log4j-core"),("per-vpn-gateway","openssl"),("per-waf","openssl"),
 ("dmz-reverse-proxy","openssl"),("lab-ep-cse","lab-simulation-toolkit"),("lab-ep-ece","lab-simulation-toolkit"),
 ("lab-ep-mech","lab-simulation-toolkit"),("lab-ep-civil","lab-simulation-toolkit"),("svc-patch-mgmt","requests")]
for a,b in D: R("software_dependency",a,f"pkg-{b}","direct dependency",scope="direct",req=["package_compromise"])
for a,b in [("spring-web","jackson-databind"),("spring-web","tomcat-embed"),("requests","urllib3"),("urllib3","openssl"),("moodle-plugin-quiz","lodash")]:
    R("software_dependency",f"pkg-{a}",f"pkg-{b}","transitive dependency",scope="transitive",req=["package_compromise"])

# ---- campus additions (v1.1): relationships of the new systems (existing relationships unchanged)
NEW_LABS=("lab-ep-boeing","lab-ep-samsung")
for n in NEW_LABS:
    link(n,"lab-switch")
    R("access",n,"lab-fileserver","lab storage","write",trust=2,req=["credential"],ess=True)
    R("access",n,"lab-license-server","license checkout","execute",trust=2,ess=True)
    R("access",n,"lab-deploy-server","image pull","read",trust=2)
    R("access",n,"app-lms","lab coursework","write",trust=2,req=["credential"])
    R("access",n,"cld-quiklrn","online assessments in labs","write",trust=2,req=["credential"])
    R("management","svc-patch-mgmt",n,"patch/software push","execute",trust=4,req=["server_compromise"])
    R("management","lab-deploy-server",n,"image deployment","admin",trust=4,req=["server_compromise"])
    R("trust","svc-ad",n,"domain membership / GPO / credential trust",trust=4)
    R("authentication",n,"svc-ad","domain logon","read",trust=4,proto="kerberos",port=88)
    R("service_dependency",n,"svc-dns-dhcp","DNS/DHCP",ess=True)
# IoT: devices sit on the building networks (flat), and talk to their vendor clouds
link("iot-hostel-biometric","core-dist-hostel")
R("access","iot-hostel-biometric","app-hostel-mgmt","attendance upload to hostel system","write",trust=2,req=["device_credential"],proto="https",port=443)
link("iot-solar-inverters","core-dist-academic")
R("service_dependency","iot-solar-inverters","cld-solar-monitoring","telemetry upload to vendor portal")
R("trust","cld-solar-monitoring","iot-solar-inverters","vendor cloud trusted to push settings/firmware",trust=2)
link("iot-bus-gps","ext-internet")
R("access","iot-bus-gps","cld-bus-tracking","GPS position upload (cellular)","write",trust=1,req=["device_credential"],proto="https",port=443)
R("service_dependency","app-website","cld-bus-tracking","live bus locations shown on website")
R("trust","cld-bus-tracking","app-website","website embeds the tracking widget/script",trust=2)
# QuiKLRN (SaaS assessments)
for e in ("stu-ep-laptops","stu-ep-mobiles","stu-ep-byod"):
    R("access",e,"cld-quiklrn","online assessments","write",trust=2,req=["credential"],ess=(e=="stu-ep-laptops"))
for e in ("fac-ep-laptops","fac-ep-desktops"):
    R("access",e,"cld-quiklrn","set and grade assessments","write",trust=3,req=["credential"])
R("trust","svc-sso-idp","cld-quiklrn","SAML federation (assumed)",trust=4)
# SAP (fees, results)
R("authentication","app-sap","svc-sso-idp","application login via SSO","read",trust=4,ess=True,proto="https",port=443)
R("trust","svc-sso-idp","app-sap","SSO assertion trust",trust=5)
R("data_access","app-sap","db-sap","application data store","write",trust=4,ess=True,proto="tcp",port=30015)
R("data_access","svc-backup","db-sap","backup read access","read",trust=4,req=["server_compromise"])
R("service_dependency","app-sap","svc-dns-dhcp","name resolution",ess=True)
R("hosted_on","app-sap","svc-vm-cluster","runs as virtual machine",trust=5)
R("access","adm-ep-finance","app-sap","fee management","write",trust=5,req=["credential"],ess=True)
R("access","adm-ep-exam-cell","app-sap","results publication","write",trust=5,req=["credential"],ess=True)
R("access","adm-ep-registrar","app-sap","student records","read",trust=4,req=["credential"])
R("access","fac-ep-hod","app-sap","department results","read",trust=3,req=["credential"])
for e in ("stu-ep-laptops","stu-ep-mobiles"):
    R("access",e,"app-sap","view fees and results","read",trust=2,req=["credential"])
R("service_dependency","app-sap","cld-quiklrn","import assessment marks")
R("trust","cld-quiklrn","app-sap","SAP trusts imported marks",trust=3)
R("api_integration","app-sap","api-kotak-fees","fee collection and reconciliation",trust=2,ess=True,req=["api_credential"],proto="https",port=443)
# Kotak Bank
R("vendor_supplies","ven-kotak-bank","api-kotak-fees","bank operates the fee-payment API")
# fee payment page (students redirected from the portal / SAP); payment result comes back through the fee API
R("vendor_supplies","ven-kotak-bank","cld-kotak-payment-page","bank operates the fee payment page")
for e in ("stu-ep-laptops","stu-ep-mobiles","stu-ep-byod"):
    R("access",e,"cld-kotak-payment-page","pay fees","write",trust=2,req=["credential"])
    R("trust","cld-kotak-payment-page",e,"students trust the bank page they are redirected to (scripts, downloads, credential prompts)",trust=2)
R("service_dependency","app-student-portal","cld-kotak-payment-page","fee payment redirect")
R("service_dependency","app-sap","cld-kotak-payment-page","fee payment redirect")
# corporate banking portal used by the finance office
R("vendor_supplies","ven-kotak-bank","cld-kotak-corporate-banking","bank operates the corporate banking portal")
R("access","adm-ep-finance","cld-kotak-corporate-banking","collections, statements, payments","write",trust=5,req=["credential"],ess=True)
R("trust","cld-kotak-corporate-banking","adm-ep-finance","finance staff open statements/files downloaded from the portal",trust=3)
# branch devices on the college network, remotely managed by the bank
link("bnk-branch-devices","core-dist-admin")
R("management","ven-kotak-bank","bnk-branch-devices","bank remote management of branch devices","admin",trust=3,req=["vendor_credential"])

# ---- controls
C=[]
def CT(id,name,type,cat,dep,eff,desc,nodes=(),zones=(),rels=(),**params):
    C.append(dict(id=id,name=name,type=type,category=cat,deployed=dep,targets_nodes=list(nodes),targets_zones=list(zones),
        targets_relationships=list(rels),assumed_effectiveness=eff,parameters=params,description=desc+" (effectiveness is a HYPOTHETICAL assumption)"))
CT("ctl-perimeter-acl","Perimeter firewall ACLs","firewall_acl","preventive",True,0.60,"Default-deny inbound policy at the perimeter",nodes=["per-perimeter-firewall"])
CT("ctl-internal-acl","Inter-zone firewall ACLs (baseline)","firewall_acl","preventive",True,0.45,"Coarse zone-to-zone policy",nodes=["core-internal-firewall"])
CT("ctl-waf","Web application firewall","firewall_acl","preventive",True,0.35,"Filters common web attacks to public apps",nodes=["per-waf"])
CT("ctl-guest-isolation","Guest network isolation","network_segmentation","preventive",True,0.90,"Guest VLAN has internet-only egress",zones=["z-guest"])
CT("ctl-ids-baseline","Perimeter IDS monitoring","ids_monitoring","detective",True,0.30,"Passive detection at perimeter and DMZ",nodes=["per-ids-ips"],zones=["z-perimeter","z-dmz"],assumed_detection_delay_hours=12)
CT("ctl-endpoint-protection","Endpoint protection on managed devices","endpoint_protection","detective",True,0.40,"Antivirus/EDR-lite on managed endpoints",
   nodes=["fac-ep-laptops","fac-ep-desktops","fac-ep-hod","adm-ep-office","adm-ep-finance","adm-ep-exam-cell","adm-ep-registrar","adm-ep-hr","adm-ep-principal","adm-ep-it-admin"])
CT("ctl-mfa-vpn","MFA on VPN gateway","mfa","preventive",False,0.85,"Second factor for remote access",nodes=["per-vpn-gateway"])
CT("ctl-mfa-sso","MFA on SSO identity provider","mfa","preventive",False,0.80,"Second factor for all SSO-protected apps",nodes=["svc-sso-idp"])
CT("ctl-mfa-privileged","MFA for privileged administration","mfa","preventive",False,0.85,"Second factor for IT admin and directory",nodes=["adm-ep-it-admin","svc-ad"])
CT("ctl-seg-student-labs","Segment student and lab networks","network_segmentation","preventive",False,0.70,"Restrict student/lab access to required services only",zones=["z-student","z-labs"])
CT("ctl-seg-admin-finance","Segment admin and finance network","network_segmentation","preventive",False,0.70,"Isolate admin/finance hosts behind tight ACLs",zones=["z-admin"])
CT("ctl-seg-services-db","Segment core services and databases","network_segmentation","preventive",False,0.60,"Only application tier may reach databases",zones=["z-services"])
CT("ctl-acl-dmz-to-core","Tighten DMZ-to-core firewall rules","firewall_acl","preventive",False,0.60,"Allow DMZ apps only to required DB/identity ports",
   rels=["netw__dmz-switch__core-internal-firewall","netw__core-internal-firewall__core-sw-b"])
CT("ctl-least-priv-admin","Least privilege for admin tooling","least_privilege","preventive",False,0.50,"Remove standing admin rights; scope patch/backup tools",nodes=["adm-ep-it-admin","svc-ad","svc-patch-mgmt","svc-backup"])
CT("ctl-least-priv-db","Least privilege for application DB accounts","least_privilege","preventive",False,0.40,"Per-application DB accounts with minimum rights",
   nodes=["db-student-records","db-erp","db-finance","db-exam"])
CT("ctl-patch-critical-deps","Patch critical vulnerable libraries","dependency_patching","preventive",False,0.90,"Upgrade log4j/commons-text class libraries",nodes=["pkg-log4j-core","pkg-commons-text"])
CT("ctl-patch-all-deps","Patch all packages with known vulnerabilities","dependency_patching","preventive",False,0.80,"Upgrade every vulnerable package",
   nodes=[f"pkg-{n}" for n,_,_,_,v in PK if v])
CT("ctl-patch-edge","Patch VPN appliance and public CMS","dependency_patching","preventive",False,0.85,"Apply vendor fixes to internet-facing components",nodes=["per-vpn-gateway","app-website"])
CT("ctl-vendor-restriction","Restrict vendor remote access (JIT, jump host)","vendor_restriction","preventive",False,0.70,"Time-boxed, monitored vendor sessions",nodes=["ven-managed-it","ven-erp","ven-library-saas"])
CT("ctl-api-auth","Strong API authentication","api_authentication","preventive",False,0.70,"mTLS/OAuth2 with rotated secrets for vendor APIs",nodes=["api-payment-gateway","api-erp-vendor-sync","api-sms-gateway"])
CT("ctl-detection-soc","Monitored detection (SIEM + alerting)","detection_delay","reactive",False,0.50,"Reduces time to detect",nodes=["svc-siem"],assumed_mean_detection_hours=4)
CT("ctl-response-playbook","Incident response playbook","response_delay","reactive",False,0.50,"Reduces time to respond after detection",nodes=["svc-siem"],assumed_mean_response_hours=2)
CT("ctl-endpoint-isolation","Automated endpoint isolation","endpoint_isolation","reactive",False,0.60,"Quarantine compromised endpoint groups without taking down the VLAN",
   zones=["z-student","z-labs","z-faculty","z-admin"],assumed_isolation_delay_hours=1)
CT("ctl-vendor-disable","Vendor account disabling","vendor_account_disable","reactive",False,0.80,"Disable compromised vendor accounts/VPN profiles",
   nodes=["ven-erp","ven-managed-it","ven-library-saas","ven-payment-gateway","ven-sms-provider"],assumed_response_delay_hours=2)
CT("ctl-comm-block-api","Block communication to compromised API/vendor","communication_block","reactive",False,0.70,"Egress block on affected external endpoints",
   nodes=["api-payment-gateway","api-sms-gateway","api-erp-vendor-sync","api-scholarship-portal","api-cloud-email"])
CT("ctl-emergency-containment","Targeted emergency containment","emergency_containment","reactive",False,0.90,
   "Isolate only the affected segment; MUST preserve essential college services (never campus-wide shutdown)",
   zones=["z-admin","z-services","z-apps"],preserves_essential_flows=True,scope="affected segment only")

# campus additions (v1.1): controls for the new systems (existing controls unchanged)
CT("ctl-seg-iot","Isolate campus IoT devices (own VLAN, vendor-cloud egress only)","network_segmentation","preventive",False,0.80,
   "Biometric, GPS and solar devices get no lateral access to campus networks",zones=["z-iot"])
CT("ctl-iot-quarantine","Quarantine compromised IoT devices","endpoint_isolation","reactive",False,0.70,
   "Disable the switch ports / SIM of affected IoT device groups",zones=["z-iot"],assumed_isolation_delay_hours=1)
CT("ctl-comm-block-saas","Block integration with compromised SaaS / bank API","communication_block","reactive",False,0.70,
   "Suspend SAP's mark import / fee API and the website's tracking widget until verified",
   nodes=["cld-quiklrn","cld-bus-tracking","cld-solar-monitoring","api-kotak-fees","cld-kotak-payment-page","cld-kotak-corporate-banking"])

CT("ctl-seg-bank-branch","Separate bank branch network from the campus LAN","network_segmentation","preventive",False,0.85,
   "Bank terminals/ATM/card machines on their own VLAN with egress only to the bank",zones=["z-bank"])

# ---- continuity rules
S=lambda **k:k
RULES=[
 S(id="cr-student-portal-lms",name="Student devices -> Student portal and LMS",description="Students must reach the portal and LMS",kind="reachability",
   sources=S(ids=["stu-ep-laptops","stu-ep-mobiles","stu-ep-byod"]),targets=S(ids=["app-student-portal","app-lms"]),allowed_edge_types=["network_connection"]),
 S(id="cr-faculty-portal-lms",name="Faculty -> Faculty portal and LMS",kind="reachability",
   sources=S(ids=["fac-ep-laptops","fac-ep-desktops","fac-ep-hod"]),targets=S(ids=["app-faculty-portal","app-lms"]),allowed_edge_types=["network_connection"]),
 S(id="cr-admin-erp",name="Admin -> ERP",kind="reachability",
   sources=S(ids=["adm-ep-office","adm-ep-registrar","adm-ep-hr"]),targets=S(ids=["app-erp"]),allowed_edge_types=["network_connection"]),
 S(id="cr-finance-app",name="Finance office -> Finance application",kind="reachability",
   sources=S(ids=["adm-ep-finance"]),targets=S(ids=["app-finance"]),allowed_edge_types=["network_connection"]),
 S(id="cr-finance-payment",name="Authorized finance applications -> Payment gateway",
   description="Finance and admission applications keep their API route to the payment gateway",kind="reachability",
   sources=S(ids=["app-finance","app-admission-portal"]),targets=S(ids=["api-payment-gateway"]),allowed_edge_types=["api_integration"]),
 S(id="cr-exam-cell",name="Exam cell -> Examination system",kind="reachability",
   sources=S(ids=["adm-ep-exam-cell"]),targets=S(ids=["app-exam-mgmt"]),allowed_edge_types=["network_connection"]),
 S(id="cr-app-databases",name="Application servers -> Required databases",kind="required_dependencies",
   sources=S(types=["application"]),relationship_types=["data_access"]),
 S(id="cr-app-identity",name="Applications -> Required identity services",kind="required_dependencies",
   sources=S(types=["application"]),relationship_types=["authentication"]),
 S(id="cr-endpoint-dns",name="Managed campus endpoints -> DNS/DHCP",kind="reachability",
   sources=S(zones=["z-student","z-labs","z-faculty","z-admin"],types=["endpoint_group"]),targets=S(ids=["svc-dns-dhcp"]),allowed_edge_types=["network_connection"]),
 S(id="cr-lab-license",name="Lab workstations -> License server",kind="reachability",
   sources=S(ids=["lab-ep-cse","lab-ep-ece","lab-ep-mech","lab-ep-civil"]),targets=S(ids=["lab-license-server"]),allowed_edge_types=["network_connection"]),
]
META=dict(dataset_id="synthetic-campus-v1",name="Synthetic Engineering College Network",version="1.1.0",synthetic=True,
 description="Hypothetical engineering-college infrastructure for ImpactGraph development. v1.1 adds campus systems named by the project team "
             "(Boeing/Samsung labs, hostel biometrics, bus GPS, rooftop solar, QuiKLRN, SAP, Kotak Bank); their attributes remain hypothetical.",
 disclaimer="ALL DATA IS SYNTHETIC AND HYPOTHETICAL. It is NOT RVCE infrastructure. Probabilities, effectiveness and criticality values are modelling assumptions, not measurements.")
# HYPOTHETICAL relative cost (effort units; 0 = already deployed) and operational burden index (0-1)
COST={"ctl-mfa-vpn":(1,0.05),"ctl-mfa-sso":(2,0.10),"ctl-mfa-privileged":(1,0.05),"ctl-seg-student-labs":(4,0.20),
 "ctl-seg-admin-finance":(3,0.10),"ctl-seg-services-db":(4,0.10),"ctl-acl-dmz-to-core":(2,0.05),"ctl-least-priv-admin":(3,0.15),
 "ctl-least-priv-db":(3,0.10),"ctl-patch-critical-deps":(2,0.05),"ctl-patch-all-deps":(4,0.10),"ctl-patch-edge":(1,0.05),
 "ctl-vendor-restriction":(2,0.15),"ctl-api-auth":(3,0.05),"ctl-detection-soc":(5,0.05),"ctl-response-playbook":(2,0.05),
 "ctl-endpoint-isolation":(3,0.10),"ctl-seg-iot":(2,0.05),"ctl-iot-quarantine":(1,0.05),"ctl-comm-block-saas":(1,0.15),"ctl-seg-bank-branch":(2,0.05),"ctl-vendor-disable":(1,0.10),"ctl-comm-block-api":(1,0.10),"ctl-emergency-containment":(2,0.25)}
for c in C:
    c["implementation_cost"],c["operational_impact"]=COST.get(c["id"],(0,0.0))
def dump(name,obj): (OUT/name).write_text(json.dumps(obj,indent=1)+"\n",encoding="utf-8")
dump("metadata.json",META)
dump("zones.json",[dict(id=i,name=n,trust_level=t,kind=k,description=d) for i,n,t,k,d in ZONES])
dump("nodes.json",NODES); dump("relationships.json",REL); dump("controls.json",C); dump("continuity_rules.json",RULES)
print(len(NODES),"nodes",len(REL),"rels",len(C),"controls",len(RULES),"rules")
