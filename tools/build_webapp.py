#!/usr/bin/env python3
"""
Build NetSpector.html (the offline web app) from webapp/template.html and webapp/*.js.

The report texts, value labels and version are taken from netspector.py, so the Python CLI
and the web app always produce the same wording in English and Spanish.

    python tools/build_webapp.py          # write NetSpector.html
    python tools/build_webapp.py --check  # exit 1 if NetSpector.html is out of date (used by CI)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import netspector  # noqa: E402

JS_FILES = ("app_core.js", "app_web.js", "app_report.js", "app_ui.js")


def build():
    template = (ROOT / "webapp" / "template.html").read_text(encoding="utf-8")
    data = "\n".join([
        f"const NETSPECTOR_VERSION = {json.dumps(netspector.VERSION)};",
        f"const REPORT_TEXT = {json.dumps(netspector.REPORT_TEXT, ensure_ascii=False, indent=1)};",
        f"const VALUE_LABELS_ES = {json.dumps(netspector.VALUE_LABELS_ES, ensure_ascii=False, indent=1)};",
    ])
    app = "\n".join((ROOT / "webapp" / name).read_text(encoding="utf-8") for name in JS_FILES)
    if "</script" in data.lower() or "</script" in app.lower():
        raise SystemExit("A '</script' sequence in the injected code would break the page.")
    return template.replace("/*@@VERSION@@*/", netspector.VERSION).replace("/*@@DATA@@*/", data).replace("/*@@APP@@*/", app)


def main():
    html = build()
    target = ROOT / "NetSpector.html"
    if "--check" in sys.argv:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current != html:
            print("NetSpector.html is out of date. Run: python tools/build_webapp.py")
            return 1
        print("NetSpector.html is up to date.")
        return 0
    target.write_text(html, encoding="utf-8", newline="\n")
    print(f"Wrote {target} ({len(html):,} characters)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
