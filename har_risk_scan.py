"""Find common credential fields in HAR files without printing their values."""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


MAX_BYTES = 25 * 1024 * 1024
SENSITIVE_NAMES = {
    "authorization", "proxyauthorization", "auth", "token", "accesstoken",
    "refreshtoken", "idtoken", "apikey", "xapikey", "xauthtoken",
    "password", "passwd", "secret", "clientsecret", "session", "sessionid",
    "csrftoken", "xcsrftoken", "xsrftoken", "xxsrftoken", "key", "code",
    "signature", "xamzsignature", "xgoogsignature",
    "otp", "xotp", "onetimepassword", "privatekey", "webhooksecret",
    "signingsecret", "sessiontoken", "bearertoken",
    "awssecretaccesskey", "encryptionkey",
}


def normalized_name(name):
    return re.sub(r"[-_\s]", "", name).lower()


def multipart_fields(text, boundary):
    """Return name/value pairs from a multipart body, or None if unparseable.

    Only part names and whether a value is present matter to the caller;
    values themselves are never reported.
    """
    if not boundary:
        return None
    delimiter = "--" + boundary
    if delimiter not in text:
        return None
    fields = []
    for part in text.split(delimiter)[1:]:
        if part.startswith("--"):
            break
        if part.startswith("\r\n"):
            part = part[2:]
        elif part.startswith("\n"):
            part = part[1:]
        header, sep, value = part.partition("\r\n\r\n")
        if not sep:
            header, sep, value = part.partition("\n\n")
        if not sep:
            continue
        name = None
        for line in header.splitlines():
            if line.lower().startswith("content-disposition:"):
                match = re.search(r'name="([^"]*)"|name=([^;\s]+)', line)
                if match:
                    name = match.group(1) if match.group(1) is not None else match.group(2)
                break
        if name is None:
            continue
        if value.endswith("\r\n"):
            value = value[:-2]
        elif value.endswith("\n"):
            value = value[:-1]
        fields.append({"name": name, "value": value})
    return fields


def scan_har(data):
    """Return locations and rule names only; never include input values or URLs."""
    if not isinstance(data, dict) or not isinstance(data.get("log"), dict):
        raise ValueError("Expected a HAR log object")
    entries = data["log"].get("entries")
    if not isinstance(entries, list):
        raise ValueError("Expected HAR entries")
    findings = []
    uninspected = []

    def finding(index, direction, location, rule):
        findings.append({"entry": index, "direction": direction,
                         "location": location, "rule": rule})

    def check_pairs(items, index, direction, location, cookies=False):
        if not isinstance(items, list):
            raise ValueError("Expected a list of HAR name/value pairs")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Expected a HAR name/value object")
            name, value = item.get("name"), item.get("value")
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError("Expected string names and values")
            key = normalized_name(name)
            if value and (cookies or key in {"cookie", "setcookie"}):
                finding(index, direction, location, "cookie")
            elif value and key in SENSITIVE_NAMES:
                finding(index, direction, location, "credential_field")

    def check_body(body, index, direction):
        if not isinstance(body, dict):
            raise ValueError("Expected a HAR body object")
        if "params" in body:
            check_pairs(body["params"], index, direction, "body.params")
        text = body.get("text", "")
        if not isinstance(text, str):
            raise ValueError("Expected HAR body text")
        if not text:
            return
        mime = body.get("mimeType", "")
        if not isinstance(mime, str):
            raise ValueError("Expected a MIME type")
        mime_parts = mime.split(";")
        mime = mime_parts[0].strip().lower()
        mime_params = {}
        for part in mime_parts[1:]:
            key, sep, value = part.partition("=")
            if sep:
                mime_params[key.strip().lower()] = value.strip().strip('"')
        if body.get("encoding"):
            reason = "encoded_body"
        elif mime == "application/x-www-form-urlencoded":
            check_pairs([{"name": k, "value": v} for k, v in parse_qsl(text)],
                        index, direction, "body.form")
            return
        elif mime == "multipart/form-data":
            fields = multipart_fields(text, mime_params.get("boundary", ""))
            if fields is None:
                reason = "invalid_multipart_body"
            else:
                check_pairs(fields, index, direction, "body.multipart")
                return
        elif mime == "application/json" or mime.endswith("+json"):
            try:
                pending = [json.loads(text)]
            except (ValueError, RecursionError):
                reason = "invalid_json_body"
            else:
                while pending:
                    value = pending.pop()
                    if isinstance(value, dict):
                        for name, child in value.items():
                            if (normalized_name(name) in SENSITIVE_NAMES
                                    and child not in (None, "", [], {})):
                                finding(index, direction, "body.json", "credential_field")
                            pending.append(child)
                    elif isinstance(value, list):
                        pending.extend(value)
                return
        elif mime in ("application/xml", "text/xml") or mime.endswith("+xml"):
            # DOCTYPE/ENTITY can trigger entity expansion in XML parsers;
            # report such bodies as uninspected instead of parsing them.
            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                reason = "unsafe_xml_body"
            else:
                try:
                    root = ET.fromstring(text)
                except ET.ParseError:
                    reason = "invalid_xml_body"
                else:
                    for element in root.iter():
                        tag = element.tag.rsplit("}", 1)[-1]
                        if (normalized_name(tag) in SENSITIVE_NAMES
                                and element.text and element.text.strip()):
                            finding(index, direction, "body.xml",
                                    "credential_field")
                        for attr, value in element.attrib.items():
                            attr = attr.rsplit("}", 1)[-1]
                            if (value and normalized_name(attr)
                                    in SENSITIVE_NAMES):
                                finding(index, direction, "body.xml",
                                        "credential_field")
                    return
        else:
            # shortcut: structured bodies only; add other formats with regression tests.
            reason = "unsupported_body"
        uninspected.append({"entry": index, "direction": direction, "reason": reason})

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError("Expected a HAR entry")
        for direction in ("request", "response"):
            message = entry.get(direction)
            if not isinstance(message, dict):
                raise ValueError("Expected request and response objects")
            check_pairs(message.get("headers", []), index, direction, "headers")
            check_pairs(message.get("cookies", []), index, direction, "cookies", cookies=True)
            if direction == "request":
                url = message.get("url")
                if not isinstance(url, str):
                    raise ValueError("Expected a request URL")
                parts = urlsplit(url)
                if parts.username is not None or parts.password is not None:
                    finding(index, direction, "url", "url_credentials")
                for location, pairs in (("url.query", parse_qsl(parts.query)),
                                        ("url.fragment", parse_qsl(parts.fragment))):
                    check_pairs([{"name": k, "value": v} for k, v in pairs],
                                index, direction, location)
                check_pairs(message.get("queryString", []), index, direction, "queryString")
                if "postData" in message:
                    check_body(message["postData"], index, direction)
            elif "content" in message:
                check_body(message["content"], index, direction)

    return {"entries": len(entries), "findings": findings, "uninspected_bodies": uninspected}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har", type=Path, help="HAR file to inspect locally (maximum 25 MiB)")
    args = parser.parse_args(argv)
    try:
        with args.har.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("HAR input too large")
        report = scan_har(json.loads(raw.decode("utf-8-sig")))
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print("Invalid or unreadable HAR input (maximum 25 MiB). No input data was printed.",
              file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 1 if report["findings"] or report["uninspected_bodies"] else 0


if __name__ == "__main__":
    sys.exit(main())
