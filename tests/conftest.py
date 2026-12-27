import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import netspector  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated_language(tmp_path, monkeypatch):
    """Every test runs in English with a private config dir, so nothing touches the user's settings."""
    monkeypatch.setenv("NETSPECTOR_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("NETSPECTOR_LANG", raising=False)
    netspector.set_language("en")
    netspector.set_report_language("en")
    yield
    netspector.set_language("en")
    netspector.set_report_language("en")


@pytest.fixture
def fixtures():
    return FIXTURES
