import json

import pytest

import netspector as ns


def test_language_normalization():
    assert ns.normalize_language("es_ES.UTF-8") == "es"
    assert ns.normalize_language("Spanish_Spain") == "es"
    assert ns.normalize_language("EN") == "en"
    assert ns.normalize_language("fr") is None


def test_all_message_keys_exist_in_both_languages():
    assert set(ns.MESSAGES["en"]) == set(ns.MESSAGES["es"])
    assert set(ns.REPORT_TEXT["en"]) == set(ns.REPORT_TEXT["es"])


def test_translation_helpers():
    ns.set_language("es")
    assert ns.t("upd.title").strip() == "NetSpector - Actualización"
    ns.set_report_language("es")
    assert ns.label("Critical", "severity") == "Crítica"
    assert ns.label("Low", "effort") == "Bajo"
    assert ns.label("Pass", "status") == "Cumple"
    ns.set_report_language("en")
    assert ns.label("Critical", "severity") == "Critical"


def test_resolve_language_priority(monkeypatch):
    monkeypatch.setenv("NETSPECTOR_LANG", "es")
    assert ns.resolve_language() == "es"
    assert ns.resolve_language("en") == "en"


def test_set_lang_persists(tmp_path):
    assert ns.main(["--set-lang", "es"]) == 0
    data = json.loads(open(ns.config_path(), encoding="utf-8").read())
    assert data["language"] == "es"
    assert ns.load_saved_language() == "es"


def test_version_comparison():
    v = ns._parse_version
    assert v("3.0.0") == v("3.0") == v("v3")
    assert v("3.0.0rc1") < v("3.0.0") < v("3.0.1") < v("3.1")
    assert ns._extract_remote_version('VERSION = "9.9.9"\n') == "9.9.9"


def test_init_creates_templates_without_overwriting(tmp_path):
    (tmp_path / "general.txt").write_text("keep me", encoding="utf-8")
    assert ns.main(["--lang", "en", "-d", str(tmp_path), "--init"]) == 0
    assert (tmp_path / "general.txt").read_text(encoding="utf-8") == "keep me"
    assert "[5.1 Accounts and authentication]" in (tmp_path / "controls.txt").read_text(encoding="utf-8")
    assert (tmp_path / "findings.txt").exists()


def test_cli_generates_report_and_exports(fixtures, tmp_path):
    import shutil
    folder = tmp_path / "ev"
    shutil.copytree(fixtures / "web", folder)
    out = tmp_path / "out" / "audit.html"
    code = ns.main(["--lang", "en", "-d", str(folder), "-o", str(out), "-a", "Jane", "-t", "Web audit",
                    "--json", "--csv", "--no-open", "--no-survey"])
    assert code == 0
    assert out.exists() and out.with_suffix(".json").exists() and out.with_suffix(".csv").exists()
    html = out.read_text(encoding="utf-8")
    assert "Web audit" in html and "Jane" in html


def test_cli_errors(tmp_path):
    with pytest.raises(SystemExit):
        ns.main(["--lang", "en", "-d", str(tmp_path / "missing"), "--no-open", "--no-survey"])
    with pytest.raises(SystemExit) as exc:
        ns.main(["--lang", "en", "--bogus"])
    assert exc.value.code == 2


def test_legacy_flags_still_work(fixtures, tmp_path):
    import shutil
    folder = tmp_path / "ev"
    shutil.copytree(fixtures / "host", folder)
    assert ns.main(["--lang", "en", "--directorio", str(folder), "-e", "r.html", "-n", "Old", "-f", "--modo", "equipo",
                    "--no-open", "--no-survey"]) == 0
    assert "Old" in (folder / "r.html").read_text(encoding="utf-8")
