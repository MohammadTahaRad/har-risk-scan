import json
import unittest

from har_risk_scan import scan_har


SECRET = "synthetic-secret-never-print-this"
BOUNDARY = "----WebKitFormBoundary7MA4YWxkTrZu0gW"


def sample(body):
    return {"log": {"entries": [{
        "request": {"url": "https://example.test/", "headers": [], "cookies": [],
                    "postData": body},
        "response": {"headers": [], "cookies": []},
    }]}}


def multipart(*parts, boundary=BOUNDARY, newline="\r\n"):
    chunks = []
    for name, value in parts:
        chunks.append(
            f"--{boundary}{newline}"
            f'Content-Disposition: form-data; name="{name}"{newline}{newline}'
            f"{value}{newline}")
    chunks.append(f"--{boundary}--{newline}")
    return "".join(chunks)


class MultipartBodyTests(unittest.TestCase):
    def body(self, text, boundary=BOUNDARY):
        mime = "multipart/form-data"
        if boundary is not None:
            mime += f"; boundary={boundary}"
        return {"mimeType": mime, "text": text}

    def test_sensitive_multipart_field_is_flagged(self):
        text = multipart(("username", "taha"), ("password", SECRET))
        report = scan_har(sample(self.body(text)))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["location"], "body.multipart")
        self.assertEqual(report["findings"][0]["rule"], "credential_field")
        self.assertEqual(report["uninspected_bodies"], [])
        self.assertNotIn(SECRET, json.dumps(report))

    def test_clean_multipart_body_is_inspected(self):
        text = multipart(("username", "taha"), ("comment", "hello"))
        report = scan_har(sample(self.body(text)))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"], [])

    def test_empty_sensitive_multipart_value_is_ignored(self):
        report = scan_har(sample(self.body(multipart(("token", "")))))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"], [])

    def test_missing_boundary_is_reported_uninspected(self):
        text = multipart(("password", SECRET))
        report = scan_har(sample(self.body(text, boundary=None)))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"][0]["reason"],
                         "invalid_multipart_body")
        self.assertNotIn(SECRET, json.dumps(report))

    def test_lf_only_body_with_unquoted_name(self):
        text = ("--abc\nContent-Disposition: form-data; name=api_key\n\n"
                f"{SECRET}\n--abc--\n")
        report = scan_har(sample(self.body(text, boundary="abc")))
        self.assertEqual(len(report["findings"]), 1)
        self.assertNotIn(SECRET, json.dumps(report))


if __name__ == "__main__":
    unittest.main()
