import netspector as ns


# ----------------------------------------------------------------- Nmap
def test_nmap_text_multi_host_and_nse(fixtures):
    hosts = ns.parse_nmap_hosts((fixtures / "infra" / "nmap_lan.txt").read_text(encoding="utf-8"), "nmap_lan.txt")
    assert set(hosts) == {"10.0.0.1", "10.0.0.10", "10.0.0.20"}
    gw = hosts["10.0.0.1"]
    assert gw["hostname"] == "gw.lab"
    assert gw["mac"] == "AA:BB:CC:00:00:01" and gw["vendor"] == "Ubiquiti Inc"
    assert (80, "tcp") in gw["ports"] and gw["ports"][(80, "tcp")]["version"] == "lighttpd 1.4.59"
    scripts = {s["script"]: s for s in hosts["10.0.0.20"]["scripts"]}
    assert scripts["ftp-anon"]["port"] == "21/tcp"
    assert "CVE-2023-38408" in scripts["vulners"]["output"]


def test_nmap_grepable():
    text = "Host: 10.1.1.5 (db.lab)\tPorts: 22/open/tcp//ssh//OpenSSH 8.9/, 5432/open/tcp//postgresql///\n"
    hosts = ns.parse_nmap_hosts(text)
    assert set(hosts["10.1.1.5"]["ports"]) == {(22, "tcp"), (5432, "tcp")}


def test_nmap_ports_without_header_infer_ip_from_name():
    hosts = ns.parse_nmap_hosts("PORT   STATE SERVICE\n80/tcp open  http\n", "scan_192.168.5.9.txt")
    assert "192.168.5.9" in hosts


def test_nmap_xml(fixtures):
    hosts, meta = ns.parse_nmap_xml((fixtures / "infra" / "nmap_web.xml").read_text(encoding="utf-8"))
    assert meta["version"] == "7.94"
    h = hosts["10.0.0.40"]
    assert h["hostname"] == "web01.lab" and h["vendor"] == "Raspberry Pi"
    assert set(h["ports"]) == {(443, "tcp"), (8080, "tcp")}  # closed port 25 ignored
    assert h["ports"][(443, "tcp")]["version"] == "nginx 1.18.0"
    assert h["os"].startswith("Linux 5.4")
    assert h["scripts"][0]["script"] == "ssl-enum-ciphers"


def test_nse_findings(fixtures):
    hosts = ns.parse_nmap_hosts((fixtures / "infra" / "nmap_lan.txt").read_text(encoding="utf-8"))
    titles = {f["title"]: f for f in ns.build_nse_findings(hosts, "")}
    vulners = next(f for t, f in titles.items() if t.startswith("Software with known vulnerabilities"))
    assert vulners["severity"] == "Critical" and vulners["cvss"] == "9.8"
    assert "CVE-2023-38408" in vulners["cve"] and "EXPLOIT" in vulners["exploit"].upper()
    assert "Anonymous FTP access allowed" in titles
    assert "SMB signing not required" in titles


def test_nse_ignores_errors_and_negative_results():
    hosts = {"1.1.1.1": {"ip": "1.1.1.1", "ports": {(80, "tcp"): {"service": "http"}}, "scripts": [
        {"port": "80/tcp", "script": "http-sql-injection", "output": "ERROR: Script execution failed"},
        {"port": "80/tcp", "script": "http-stored-xss", "output": "Couldn't find any stored XSS vulnerabilities."},
        {"port": "80/tcp", "script": "http-vuln-x", "output": "State: NOT VULNERABLE"},
    ]}}
    assert ns.build_nse_findings(hosts, "") == []


# ----------------------------------------------------------------- Netdiscover / ss
def test_netdiscover(fixtures):
    text = (fixtures / "infra" / "netdiscover.txt").read_text(encoding="utf-8")
    assert ns.is_netdiscover("netdiscover.txt", text)
    nd = ns.parse_netdiscover(text)
    assert len(nd["hosts"]) == 7
    assert nd["hosts"]["10.0.0.10"]["vendor"] == "Dell Inc."


def test_netdiscover_needs_more_than_one_headerless_line():
    line = "10.0.0.5  aa:bb:cc:dd:ee:ff  1  60  Some vendor\n"
    assert not ns.is_netdiscover("notes.txt", line)
    assert ns.is_netdiscover("notes.txt", line * 3)


def test_ss_detection_uses_filename_tokens_not_substrings():
    text = "admin:password123\nroot:toor\n"
    for name in ("password.txt", "access.log", "assessment.txt", "issues.txt"):
        assert not ns.is_ss_output(name, text), name
    assert ns.is_ss_output("ss.txt", "")
    assert ns.is_ss_output("server01_ss.txt", "")
    assert ns.is_ss_output("anything.txt", "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port")


def test_parse_ss(fixtures):
    sockets = ns.parse_ss((fixtures / "host" / "ss.txt").read_text(encoding="utf-8"))
    assert sockets[(22, "tcp")] == {"bind": "0.0.0.0", "process": "sshd"}
    assert ns.reachability(sockets[(3306, "tcp")]["bind"]) == "Localhost only"


# ----------------------------------------------------------------- Roles
def test_role_dns_substring_bug_fixed():
    # 5353 and 8530 contain "53" but must not make the host a domain controller
    h = {"ip": "10.0.0.7", "ports": {(5353, "udp"): {}, (8530, "tcp"): {}, (445, "tcp"): {}}}
    assert ns.infer_host_role(h)[0] != "dc"


def test_role_ports_win_over_ip_heuristic():
    dc_at_1 = {"ip": "10.0.0.1", "ports": {(88, "tcp"): {}, (389, "tcp"): {}, (445, "tcp"): {}}}
    assert ns.infer_host_role(dc_at_1)[0] == "dc"
    router = {"ip": "10.0.0.1", "ports": {(80, "tcp"): {}, (53, "tcp"): {}}}
    assert ns.infer_host_role(router)[0] == "gateway"
    db = {"ip": "10.0.0.254", "ports": {(3306, "tcp"): {}}}
    assert ns.infer_host_role(db)[0] == "db"


# ----------------------------------------------------------------- Hydra / config evidence
def test_hydra_credentials(fixtures):
    run = ns.parse_hydra((fixtures / "infra" / "hydra_ssh.txt").read_text(encoding="utf-8"))
    assert run["version"] == "9.5"
    assert run["credentials"] == [{"port": "22", "service": "ssh", "host": "10.0.0.20", "login": "admin", "password": "admin123"}]
    run["file"] = "hydra_ssh.txt"
    finding = ns.build_hydra_findings([run], "")[0]
    assert finding["severity"] == "Critical"
    assert "admin123" not in finding["evidence"] and "a*******" in finding["evidence"]
    assert "admin123" in ns.build_hydra_findings([run], "", show_secrets=True)[0]["evidence"]


def test_hydra_without_credentials():
    run = ns.parse_hydra("Hydra v9.7\n[DATA] attacking ssh://1.2.3.4:22/\n1 of 1 target completed, 0 valid password found\n")
    assert run["credentials"] == [] and run["valid_reported"] == 0


def test_config_evidence_detection(fixtures):
    host = fixtures / "host"
    kind, data = ns.detect_config_evidence("sshd_config.txt", (host / "sshd_config.txt").read_text(encoding="utf-8"))
    assert kind == "sshd" and data["PermitRootLogin"] == "yes"
    kind, data = ns.detect_config_evidence("login_defs.txt", (host / "login_defs.txt").read_text(encoding="utf-8"))
    assert kind == "login_defs" and data["PASS_MAX_DAYS"] == 99999
    kind, data = ns.detect_config_evidence("ufw.txt", (host / "ufw.txt").read_text(encoding="utf-8"))
    assert kind == "firewall" and data["active"] is True
    kind, data = ns.detect_config_evidence("apt_upgradable.txt", (host / "apt_upgradable.txt").read_text(encoding="utf-8"))
    assert kind == "updates" and data == {"pending": 2, "security": 1}


# ----------------------------------------------------------------- Web reports
def test_zap_xml(fixtures):
    text = (fixtures / "web" / "zap_report.xml").read_text(encoding="utf-8")
    assert ns.is_zap_report("zap_report.xml", text)
    res = ns.parse_zap_report(text, "zap_report.xml")
    assert res["version"] == "2.14.0" and res["sites"] == ["https://web01.lab"]
    al = res["alerts"][0]
    assert al["severity"] == "Medium" and al["confidence"] == "High" and al["cwe"] == "CWE-693"
    assert al["uris"] == ["GET https://web01.lab/"]
    assert "<p>" not in al["description"]


def test_zap_json(fixtures):
    res = ns.parse_zap_report((fixtures / "web" / "zap_report.json").read_text(encoding="utf-8"))
    al = res["alerts"][0]
    assert al["title"] == "Cookie No HttpOnly Flag" and al["severity"] == "Low"
    assert al["uris"] == ["GET https://web01.lab/login (param: session)"]


def test_burp_xml(fixtures):
    text = (fixtures / "web" / "burp_issues.xml").read_text(encoding="utf-8")
    assert ns.is_burp_report("burp_issues.xml", text)
    res = ns.parse_burp_report(text)
    al = res["alerts"][0]
    assert al["title"] == "SQL injection" and al["severity"] == "High" and al["confidence"] == "High"
    assert al["cwe"] == "CWE-89" and al["uris"] == ["https://web01.lab/search"]
    assert res["hosts"][0]["host"] == "10.0.0.40"


def test_web_consolidation_groups_and_evaluates_controls(fixtures):
    scans = [ns.parse_zap_report((fixtures / "web" / n).read_text(encoding="utf-8"), n) for n in ("zap_report.xml", "zap_report.json")]
    scans.append(ns.parse_burp_report((fixtures / "web" / "burp_issues.xml").read_text(encoding="utf-8")))
    web = ns.consolidate_web_audit(scans, "")
    assert web["active"] and [f["severity"] for f in web["findings"]] == ["High", "Medium", "Low"]
    status = {row[0]: row[3] for row in web["controls"]["rows"]}
    assert status[ns.rt("webctl.headers")] == "Fail"
    assert status[ns.rt("webctl.injection")] == "Fail"
    assert status[ns.rt("webctl.tls")] == "Pass"


# ----------------------------------------------------------------- Canonical values
def test_severity_and_status_normalization():
    assert ns.severity_norm("Alta") == "High" and ns.severity_norm("crítica") == "Critical"
    assert ns.severity_norm("Informational") == "Info" and ns.severity_norm("7.5") == "High"
    assert ns.severity_from_cvss(9.8) == "Critical" and ns.severity_from_cvss(0) == "Info"
    assert ns.status_norm("No cumple") == "Fail" and ns.status_norm("Cumple") == "Pass"
    assert ns.status_norm("pass") == "Pass" and ns.status_norm("") == ns.NV
