# HAR Risk Scan

A small, offline check for common credential fields in HAR files before you attach a network capture to a public bug report.

Uses only the Python standard library. No account, API key, dependencies, or network requests. Reads your capture without modifying it. Reports entry indexes and rule names, never input values, URLs, hostnames, cookie names, or JSON keys.

**This is a warning tool, not an anonymizer or a guarantee that a capture is safe to share.** A zero exit code means no supported heuristic matched; manually review the original capture before sharing it.

## Quick start

Requires Python 3.10 or newer.

```sh
git clone https://github.com/MohammadTahaRad/har-risk-scan.git
cd har-risk-scan
python har_risk_scan.py /path/to/capture.har
```

On systems where Python is installed as `python3`, use `python3` instead.

Example output for a capture containing an authorization header:

```json
{
  "entries": 1,
  "findings": [
    {
      "entry": 0,
      "direction": "request",
      "location": "headers",
      "rule": "credential_field"
    }
  ],
  "uninspected_bodies": []
}
```

`entry` is a zero-based index in `log.entries`, so you can locate the issue in your local capture without printing the URL. The same credential can appear in multiple HAR locations, and each occurrence is reported.

## What it checks

- Common credential names in request and response headers, including Authorization, API keys, and CSRF tokens.
- Nonempty request and response cookies, including Cookie and Set-Cookie headers.
- URL usernames/passwords and common credential parameters in query strings and fragments.
- HAR `queryString` and request `postData.params` fields.
- Nested JSON objects/arrays and URL-encoded request or response bodies.
- `multipart/form-data` field names in request or response bodies.
- XML bodies (`application/xml`, `text/xml`, and `+xml` types such as SOAP): sensitive element and attribute names, including namespaced ones.
- Unsupported, encoded, or invalid JSON/XML/multipart bodies are reported as uninspected, instead of silently treating them as checked. XML bodies containing a `DOCTYPE` or `ENTITY` declaration are also reported as uninspected rather than parsed, to avoid entity-expansion attacks.

Names are matched without case, hyphens, underscores, or whitespace. Generic names such as `key` and `code` can produce false positives; this is intentional for a pre-share check.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No supported credential fields found and no body marked uninspected. This does not establish that the file is safe. |
| 1 | Potential credentials found, or at least one body needs manual inspection. |
| 2 | Input is unreadable, invalid, or larger than 25 MiB. No input data is printed in the error. |

The JSON report goes to standard output. Input errors go to standard error. The tool never rewrites, uploads, or redacts the original capture.

## Limits

- Does not recognize arbitrary secret values under unknown field names.
- Does not detect all personal information, credentials embedded in URL paths, custom HAR extensions, WebSocket messages, or plain text.
- Does not decode base64/compressed bodies or inspect multipart file contents.
- Checks the HAR fields described above, not every string in the file. Missing capture data cannot be inspected.
- Input is limited to 25 MiB. Reports deliberately omit detail that could leak input data, so locate findings using the entry index and location.

Never use a real credential or an unsanitized capture in an issue, test fixture, or pull request for this project.

## Development

```sh
python -m unittest discover -s tests -v
```

Tests use synthetic captures and check detection, malformed input, exit codes, input preservation, and that example secret values are absent from reports and errors. The initial implementation was prepared with AI assistance and checked with these tests.

Small, reproducible improvements are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## مجوز و توضیح کوتاه فارسی

این ابزار فایل HAR را فقط روی دستگاه خودتان برای چند الگوی رایجِ توکن، کوکی و رمز بررسی می‌کند. داده‌ای آپلود نمی‌کند و فایل اصلی را تغییر نمی‌دهد. خروجی بدون هشدار به معنی امن‌بودن فایل برای انتشار نیست؛ قبل از اشتراک‌گذاری باید خودتان فایل را بازبینی کنید.

MIT License.
