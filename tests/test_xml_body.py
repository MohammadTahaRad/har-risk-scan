import json
import unittest

from har_risk_scan import scan_har


SECRET = "synthetic-xml-secret-value"


def sample(body, direction="request"):
    entry = {
        "request": {"url": "https://example.test/", "headers": [],
                    "cookies": []},
        "response": {"headers": [], "cookies": []},
    }
    if direction == "request":
        entry["request"]["postData"] = body
    else:
        entry["response"]["content"] = body
    return {"log": {"entries": [entry]}}


def xml_body(text, mime="application/xml"):
    return {"mimeType": mime, "text": text}


class XmlBodyTests(unittest.TestCase):
    def test_sensitive_element_is_flagged(self):
        text = f"<login><username>taha</username><password>{SECRET}</password></login>"
        report = scan_har(sample(xml_body(text)))
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["location"], "body.xml")
        self.assertEqual(report["findings"][0]["rule"], "credential_field")
        self.assertEqual(report["uninspected_bodies"], [])
        self.assertNotIn(SECRET, json.dumps(report))

    def test_sensitive_attribute_and_namespaced_tag(self):
        text = ('<x:auth xmlns:x="urn:example" api-key="' + SECRET + '">'
                f"<x:access_token>{SECRET}</x:access_token></x:auth>")
        report = scan_har(sample(
            xml_body(text, "application/soap+xml"), direction="response"))
        self.assertEqual(len(report["findings"]), 2)
        self.assertTrue(all(f["direction"] == "response"
                            for f in report["findings"]))
        self.assertNotIn(SECRET, json.dumps(report))

    def test_clean_and_empty_xml_is_inspected(self):
        text = "<note><title>hi</title><token>  </token></note>"
        report = scan_har(sample(xml_body(text, "text/xml; charset=utf-8")))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"], [])

    def test_invalid_xml_is_reported_uninspected(self):
        report = scan_har(sample(xml_body(f"<login><password>{SECRET}")))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"][0]["reason"],
                         "invalid_xml_body")
        self.assertNotIn(SECRET, json.dumps(report))

    def test_doctype_entity_body_is_not_parsed(self):
        text = ('<!DOCTYPE r [<!ENTITY x "expanded">]>'
                f"<r><password>{SECRET}</password></r>")
        report = scan_har(sample(xml_body(text)))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uninspected_bodies"][0]["reason"],
                         "unsafe_xml_body")
        self.assertNotIn(SECRET, json.dumps(report))


if __name__ == "__main__":
    unittest.main()
