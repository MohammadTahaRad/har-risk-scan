import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from har_risk_scan import main, scan_har


SECRET = "synthetic-secret-never-print-this"


def sample():
    return {"log": {"entries": [{
        "request": {"url": "https://example.test/", "headers": [], "cookies": []},
        "response": {"headers": [], "cookies": []},
    }]}}


class HarRiskScanTests(unittest.TestCase):
    def test_clean_input_and_empty_capture(self):
        self.assertEqual(scan_har(sample())["findings"], [])
        self.assertEqual(scan_har({"log": {"entries": []}})["entries"], 0)

    def test_headers_and_cookies_both_directions(self):
        for direction in ("request", "response"):
            for header in ("Authorization", "X-API-Key", "Cookie", "Set-Cookie", "X-CSRF-Token"):
                with self.subTest(direction=direction, header=header):
                    data = sample()
                    data["log"]["entries"][0][direction]["headers"] = [
                        {"name": header, "value": SECRET}]
                    report = scan_har(data)
                    self.assertEqual(len(report["findings"]), 1)
                    self.assertNotIn(SECRET, json.dumps(report))

    def test_cookie_names_do_not_need_to_match_known_names(self):
        data = sample()
        data["log"]["entries"][0]["response"]["cookies"] = [
            {"name": "custom_login", "value": SECRET}]
        self.assertEqual(scan_har(data)["findings"][0]["rule"], "cookie")

    def test_url_credentials_queries_and_fragments(self):
        for url in (f"https://user:{SECRET}@example.test/",
                    f"https://example.test/?access_token={SECRET}",
                    f"https://example.test/#id_token={SECRET}",
                    f"https://example.test/?api%5Fkey={SECRET}"):
            with self.subTest(url=url):
                data = sample()
                data["log"]["entries"][0]["request"]["url"] = url
                report = scan_har(data)
                self.assertEqual(len(report["findings"]), 1)
                self.assertNotIn(SECRET, json.dumps(report))
                self.assertNotIn(url, json.dumps(report))

    def test_query_array(self):
        data = sample()
        data["log"]["entries"][0]["request"]["queryString"] = [
            {"name": "client_secret", "value": SECRET}]
        self.assertEqual(len(scan_har(data)["findings"]), 1)

    def test_nested_json_in_request_and_response(self):
        for direction, key in (("request", "postData"), ("response", "content")):
            with self.subTest(direction=direction):
                data = sample()
                data["log"]["entries"][0][direction][key] = {
                    "mimeType": "application/problem+json; charset=utf-8",
                    "text": json.dumps({"data": [{"refresh_token": SECRET}]}),
                }
                report = scan_har(data)
                self.assertEqual(len(report["findings"]), 1)
                self.assertEqual(report["uninspected_bodies"], [])
                self.assertNotIn(SECRET, json.dumps(report))

    def test_form_text_and_params(self):
        for body in ({"mimeType": "application/x-www-form-urlencoded", "text": f"password={SECRET}"},
                     {"params": [{"name": "password", "value": SECRET}]}):
            with self.subTest(body=body):
                data = sample()
                data["log"]["entries"][0]["request"]["postData"] = body
                self.assertEqual(len(scan_har(data)["findings"]), 1)

    def test_additional_credential_names(self):
        for header in ("X-OTP", "Private-Key", "Webhook-Secret", "Session-Token"):
            with self.subTest(header=header):
                data = sample()
                data["log"]["entries"][0]["request"]["headers"] = [
                    {"name": header, "value": SECRET}]
                report = scan_har(data)
                self.assertEqual(len(report["findings"]), 1)
                self.assertNotIn(SECRET, json.dumps(report))

    def test_empty_sensitive_values_are_ignored(self):
        data = sample()
        data["log"]["entries"][0]["request"]["headers"] = [
            {"name": "Authorization", "value": ""}]
        self.assertEqual(scan_har(data)["findings"], [])

    def test_uninspected_bodies_are_reported(self):
        for body, reason in (({"mimeType": "text/html", "text": SECRET}, "unsupported_body"),
                             ({"encoding": "base64", "text": SECRET}, "encoded_body"),
                             ({"mimeType": "application/json", "text": SECRET}, "invalid_json_body")):
            with self.subTest(reason=reason):
                data = sample()
                data["log"]["entries"][0]["response"]["content"] = body
                report = scan_har(data)
                self.assertEqual(report["uninspected_bodies"][0]["reason"], reason)
                self.assertNotIn(SECRET, json.dumps(report))

    def test_malformed_structure_is_rejected(self):
        for data in ([], {}, {"log": {"entries": [None]}},
                     {"log": {"entries": [{"request": [], "response": {}}]}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                scan_har(data)

    def test_malformed_pairs_are_rejected(self):
        for pairs in (None, {}, [None], [{"name": "Authorization", "value": {"bad": SECRET}}]):
            with self.subTest(pairs=pairs), self.assertRaises(ValueError):
                data = sample()
                data["log"]["entries"][0]["request"]["headers"] = pairs
                scan_har(data)

    def test_scan_does_not_mutate_input(self):
        data = sample()
        original = copy.deepcopy(data)
        scan_har(data)
        self.assertEqual(data, original)

    def run_cli(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.har"
            path.write_bytes(content)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                status = main([str(path)])
            self.assertEqual(path.read_bytes(), content)
            self.assertNotIn(SECRET, out.getvalue() + err.getvalue())
            return status, out.getvalue(), err.getvalue()

    def test_cli_clean_bom_input(self):
        status, out, err = self.run_cli(b"\xef\xbb\xbf" + json.dumps(sample()).encode())
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out)["entries"], 1)
        self.assertEqual(err, "")

    def test_cli_findings_exit_one(self):
        data = sample()
        data["log"]["entries"][0]["request"]["url"] += f"?token={SECRET}"
        self.assertEqual(self.run_cli(json.dumps(data).encode())[0], 1)

    def test_cli_uninspected_exit_one(self):
        data = sample()
        data["log"]["entries"][0]["response"]["content"] = {"text": SECRET}
        self.assertEqual(self.run_cli(json.dumps(data).encode())[0], 1)

    def test_cli_invalid_input_is_private_and_exit_two(self):
        status, out, err = self.run_cli((f'{{"{SECRET}":').encode())
        self.assertEqual(status, 2)
        self.assertEqual(out, "")
        self.assertIn("Invalid or unreadable", err)

    def test_input_size_limit(self):
        with patch("har_risk_scan.MAX_BYTES", 8):
            self.assertEqual(self.run_cli(json.dumps(sample()).encode())[0], 2)

    def test_missing_file_does_not_print_private_path(self):
        with tempfile.TemporaryDirectory() as directory:
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                status = main([str(Path(directory) / f"{SECRET}.har")])
            self.assertEqual(status, 2)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(SECRET, err.getvalue())
            self.assertNotIn(directory, err.getvalue())

    def test_arbitrary_json_keys_are_not_exposed(self):
        data = sample()
        data["log"]["entries"][0]["response"]["content"] = {
            "mimeType": "application/json",
            "text": json.dumps({SECRET: {"password": SECRET}}),
        }
        report = scan_har(data)
        self.assertEqual(len(report["findings"]), 1)
        self.assertNotIn(SECRET, json.dumps(report))

    def test_cli_malformed_url_is_private(self):
        data = sample()
        data["log"]["entries"][0]["request"]["url"] = f"https://[{SECRET}/"
        self.assertEqual(self.run_cli(json.dumps(data).encode())[0], 2)


if __name__ == "__main__":
    unittest.main()
