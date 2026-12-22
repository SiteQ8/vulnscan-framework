# Contributing

The most useful reports are about findings that were wrong. Say what was reported, what the page really does and which test it came from, and leave out the name and the address of the site.

## Set up

```bash
git clone https://github.com/SiteQ8/vulnscan-framework.git
cd vulnscan-framework
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest flake8
.venv/bin/python -m pytest tests
```

## Add a web test

1. Write a `_test_<name>()` method in `WebVulnScanner`, in `core/web_scanner.py`. It must not change or delete anything on the server.
2. Register it in `module_map` inside `scan()`, and in `DEFAULT_MODULES` if it should run every time.
3. Add a test in `tests/test_framework.py` that needs no server.
4. Add its line to the table in the README.

## Add a rule

Add an entry to `RULE_ENGINE` in `ml/predictor.py` with a name, a condition, what to check for, a level, a percentage and the CVE numbers if there are any. Look up each CVE before you write what it is.

Lines are 120 characters long at most. By contributing you agree that your work is under the MIT licence.

## A flaw in the scanner itself

Write to site@hotmail.com and please do not open a public issue for it.
