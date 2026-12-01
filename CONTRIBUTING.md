# Contributing

Please keep changes focused on detecting credential-bearing HAR fields or improving the privacy and reliability of the report.

1. Describe a concrete missed field or false positive using **synthetic data only**.
2. Add a small regression test under `tests/`.
3. Run `python -m unittest discover -s tests -v`.
4. Submit a focused PR explaining the behavior before and after the change.

Keep the tool dependency-free and offline. Never print raw input values, URLs, JSON keys, cookie names, file paths, or decoder exception text in reports or errors. Do not attach real browser captures, tokens, private URLs, or credentials to issues or PRs.

If AI tools helped prepare a change, describe what was checked and any limitations. Do not claim unrun tests or unsupported detection coverage.
