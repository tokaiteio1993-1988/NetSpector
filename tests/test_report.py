import csv
import json
import shutil

import netspector as ns


def _copy(src, dst):
    shutil.copytree(src, dst)
    return dst


def test_infra_report_end_to_end(fixtures, tmp_path):
    folder = _copy(fixtures / "infra", tmp_path / "infra")
    html, data = ns.build_report(folder, {"report_lang": "en"}, folder / "report.html")
    assert data["mode"] == "infra"
    roles = {d["ip"]: d["role"] for d in data["devices"]}
    assert roles["10.0.0.1"] == "gateway" and roles["10.0.0.10"] == "dc" and roles["10.0.0.20"] == "db"
    assert any(d["is_proxy_range"] for d in data["devices"])
    assert data["network"]["proxy_ips"] == 4
    assert data["counts"]["Critical"] == 2
    assert [f["id"] for f in data["findings"]] == [f"VUL-{i:02d}" for i in range(1, len(data["findings"]) + 1)]
    assert '<html lang="en">' in html and "Infrastructure topology" in html
    assert "admin123" not in html  # passwords are masked by default


def test_report_in_spanish(fixtures, tmp_path):
    folder = _copy(fixtures / "infra", tmp_path / "infra")
    html, data = ns.build_report(folder, {"report_lang": "es"}, folder / "report.html")
    assert '<html lang="es">' in html
    assert "Vulnerabilidades detectadas" in html and "Crítica" in html
    assert data["findings"][0]["severity"] == "Critical"  # data stays canonical


def test_host_controls_only_pass_or_fail_with_evidence(fixtures, tmp_path):
    folder = _copy(fixtures / "host", tmp_path / "host")
    _, data = ns.build_report(folder, {"report_lang": "en"}, folder / "report.html")
    assert data["mode"] == "host"
    rows = {r[0]: r for sec in data["controls"] for r in sec["rows"]}
    assert rows[ns.rt("ctl.root_ssh")][3] == "Fail"            # PermitRootLogin yes
    assert rows[ns.rt("ctl.pwd_policy")][3] == "Fail"          # PASS_MAX_DAYS 99999
    assert rows[ns.rt("ctl.firewall")][3] == "Pass"            # ufw active
    assert rows[ns.rt("ctl.updated")][3] == "Fail"             # 1 security update pending
    assert rows[ns.rt("ctl.auditd")][3] == ns.NV               # no evidence -> not verified
    assert rows[ns.rt("ctl.backups")][3] == ns.NV


def test_empty_folder_has_no_invented_compliance(tmp_path):
    _, data = ns.build_report(tmp_path, {"report_lang": "en"}, tmp_path / "report.html")
    statuses = {r[3] for sec in data["controls"] for r in sec["rows"]}
    assert statuses == {ns.NV}
    assert data["findings"] == []


def test_no_invented_tool_versions(fixtures, tmp_path):
    folder = _copy(fixtures / "infra", tmp_path / "infra")
    (folder / "netdiscover.txt").write_text((fixtures / "infra" / "netdiscover.txt").read_text(encoding="utf-8"), encoding="utf-8")
    _, data = ns.build_report(folder, {}, folder / "report.html")
    versions = {row[0]: row[1] for row in data["tools"]}
    assert versions["Netdiscover"] == ns.NV
    assert versions["THC-Hydra"] == "9.5"


def test_manual_findings_and_spanish_legacy_keys(tmp_path):
    (tmp_path / "hallazgos.txt").write_text(
        "titulo: Prueba manual\nseveridad: Alta\ncvss: 8.1\ncomponente: srv01\n---\ntitle: Second\ncvss: 3.1\n", encoding="utf-8")
    (tmp_path / "general.txt").write_text("titulo: Auditoría X\nauditor: Ana\nidioma: es\n", encoding="utf-8")
    html, data = ns.build_report(tmp_path, {}, tmp_path / "report.html")
    assert data["language"] == "es" and data["general"]["title"] == "Auditoría X"
    sev = {f["title"]: (f["severity"], f["cvss"]) for f in data["findings"]}
    assert sev == {"Prueba manual": ("High", "8.1"), "Second": ("Low", "3.1")}
    assert "Auditoría X" in html


def test_due_dates_follow_severity_sla(tmp_path):
    (tmp_path / "findings.txt").write_text("title: A\nseverity: Critical\n", encoding="utf-8")
    _, data = ns.build_report(tmp_path, {"date": "2026-01-01", "report_lang": "en"}, tmp_path / "r.html")
    assert data["findings"][0]["due_date"] == "2026-01-08"


def test_exports(fixtures, tmp_path):
    folder = _copy(fixtures / "infra", tmp_path / "infra")
    _, data = ns.build_report(folder, {}, folder / "report.html")
    ns.export_json(data, tmp_path / "r.json")
    ns.export_csv(data, tmp_path / "r.csv")
    payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert payload["findings"][0]["id"] == "VUL-01"
    db = next(d for d in payload["devices"] if d["ip"] == "10.0.0.20")
    assert "3306/tcp" in db["ports"]  # port tuples are serialized as "port/proto"
    with open(tmp_path / "r.csv", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == len(data["findings"]) and rows[0]["severity"] == "Critical"


def test_web_reports_alone_stay_in_host_mode(fixtures, tmp_path):
    folder = _copy(fixtures / "web", tmp_path / "web")
    _, data = ns.build_report(folder, {}, folder / "report.html")
    assert data["mode"] == "host"
    assert [f["severity"] for f in data["findings"]] == ["High", "Medium", "Low"]


def test_web_app_is_up_to_date():
    """NetSpector.html must be rebuilt (python tools/build_webapp.py) whenever netspector.py texts or webapp/ change."""
    import importlib.util
    from pathlib import Path
    root = Path(ns.__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("build_webapp", root / "tools" / "build_webapp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (root / "NetSpector.html").read_text(encoding="utf-8") == mod.build()


def test_own_reports_are_not_parsed_as_evidence(fixtures, tmp_path):
    folder = _copy(fixtures / "web", tmp_path / "web")
    html, _ = ns.build_report(folder, {}, folder / "report.html")
    (folder / "old_audit.html").write_text(html, encoding="utf-8")
    _, data = ns.build_report(folder, {}, folder / "report.html")
    assert all(name != "old_audit.html" for name, _, _ in data["annexes"])
