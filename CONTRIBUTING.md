# Contributing to NetSpector

Thanks for helping! Bug reports, new parsers and translations are all welcome.

## Ground rules

- **Never commit real evidence or client data.** Use synthetic files in `tests/fixtures/` (fake IPs such as `10.0.0.x`, fake hosts, fake credentials).
- Keep `netspector.py` dependency-free (Python 3.8+ standard library only) and single-file, so `install.sh` and `--update` keep working.
- Every user-facing text has an English and a Spanish version: console messages in `MESSAGES`, report texts in `REPORT_TEXT` (both in `netspector.py`). A test checks that both languages have the same keys.

## Workflow

```bash
python -m pip install pytest
python -m pytest                 # run the tests
python tools/build_webapp.py     # rebuild NetSpector.html if you touched webapp/ or REPORT_TEXT
```

- The web app sources are in `webapp/`. `NetSpector.html` is generated — do not edit it by hand (a test fails if it is out of date). Run the tests before every push.
- When you add a parser to `netspector.py`, port it to `webapp/app_core.js` / `app_web.js` / `app_report.js` so both produce the same report, and add a fixture + test.
- Bump `VERSION` in `netspector.py` and add an entry to `CHANGELOG.md` for user-visible changes.

## Adding support for a new tool

1. Add a small synthetic sample to `tests/fixtures/`.
2. Write a detector (`is_<tool>(name, text)`) that checks the **content** first; file names are only a hint (use `file_tokens()`, never substring checks).
3. Parse it into the existing structures (hosts / ports / findings / controls).
4. Add texts to `REPORT_TEXT` in both languages and tests in `tests/`.
