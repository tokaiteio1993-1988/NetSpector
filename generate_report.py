#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetSpector launcher (double-click friendly).
Runs netspector.py from the same folder; with no arguments it opens a folder picker.
https://github.com/tokaiteio1993-1988/NetSpector
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

try:
    from netspector import main, t
except ImportError as e:
    sys.exit(f"Error loading netspector.py / Error cargando netspector.py: {e}")

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(t("main.cancelled"), file=sys.stderr)
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as e:
        print(t("main.critical", error=e), file=sys.stderr)
        sys.exit(1)
