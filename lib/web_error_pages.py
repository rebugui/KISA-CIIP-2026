"""Compare saved error responses against reviewed public error templates."""

import argparse
import re
import zlib

from web_response_headers import CONNECT_RESPONSE, inspect_header_block
from webtob_directory_indexing import MAX_BYTES, read_config, read_config_bytes


LEAK = re.compile(
    r"\b(?:JEUS|WebtoB|nginx|Apache(?: Tomcat)?|Microsoft-IIS)[/ v]+\d+(?:\.\d+)*\b"
    r"|\b(?:java|javax|jakarta|jeus)\.[\w.]+(?:Exception|Error)\b"
    r"|\bat [\w.$]+\([\w.$]+\.java:\d+\)"
    r"|\btraceback \(most recent call last\):",
    re.IGNORECASE,
)

NGINX_BUILTIN_ERROR = re.compile(
    r"\A<html>\s*<head><title>([45][0-9]{2} [^<\n]{1,100})</title></head>\s*"
    r"<body>\s*<center><h1>\1</h1></center>\s*<hr><center>nginx</center>\s*"
    r"</body>\s*</html>"
)
NGINX_PACKAGED_ERROR_MARKERS = (
    "<h1>An error occurred.</h1>",
    "Sorry, the page you are looking for is currently unavailable.",
    "<em>Faithfully yours, nginx.</em>",
)


def exposes_server_details(body):
    return (
        bool(LEAK.search(body) or NGINX_BUILTIN_ERROR.match(body))
        or all(marker in body for marker in NGINX_PACKAGED_ERROR_MARKERS)
    )


def error_response_parts(data, code):
    offset = exposed = unknown = 0
    boundary = re.compile(rb"\r?\n\r?\n")
    while True:
        separator = boundary.search(data, offset)
        if not separator:
            raise ValueError("response missing header boundary")
        encoding = "utf-8-sig" if offset == 0 else "utf-8"
        headers = data[offset:separator.start()].decode(encoding).replace("\r\n", "\n")
        if "\r" in headers:
            raise ValueError("malformed response headers")
        status, disclosed, unresolved = inspect_header_block(headers)
        is_connect = offset == 0 and CONNECT_RESPONSE.fullmatch(headers.partition("\n")[0])
        offset = separator.end()
        if is_connect:
            continue
        exposed += disclosed
        unknown += unresolved
        if not status.startswith("1") or status == "101":
            break
        if any(field.partition(":")[0].lower() in {"transfer-encoding", "content-length"}
               for field in headers.split("\n")[1:]):
            raise ValueError("unexpected framing in informational response")
    if status != code:
        raise ValueError("response status differs from expected code")
    return headers, data[offset:], exposed, unknown


def dechunk(raw_body):
    body = bytearray()
    offset = 0
    while True:
        end = raw_body.find(b"\r\n", offset, offset + 18)
        if end < 0 or not re.fullmatch(rb"[0-9A-Fa-f]+", raw_body[offset:end]):
            raise ValueError("unsupported chunk size line")
        size = int(raw_body[offset:end], 16)
        start = end + 2
        if not size:
            if raw_body[start:] != b"\r\n":
                raise ValueError("unsupported chunk trailer or extra data")
            return body
        end = start + size
        if raw_body[end:end + 2] != b"\r\n":
            raise ValueError("incomplete HTTP chunk")
        body.extend(raw_body[start:end])
        offset = end + 2


def decode_body(headers, raw_body):
    framing = {"content-length": [], "content-encoding": [], "transfer-encoding": []}
    for field in headers.split("\n")[1:]:
        name, _, value = field.partition(":")
        if name.lower() in framing:
            framing[name.lower()].append(value.strip().lower())
    lengths = framing["content-length"]
    transfer = framing["transfer-encoding"]
    encoding = framing["content-encoding"]
    if transfer and (transfer != ["chunked"] or lengths):
        raise ValueError("unsupported or ambiguous transfer framing")
    if encoding not in ([], ["identity"], ["gzip"]):
        raise ValueError("unsupported content encoding")
    if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0])
                    or (lengths[0].lstrip("0") or "0") != str(len(raw_body))):
        raise ValueError("response body length differs from the declared length")
    if transfer:
        raw_body = dechunk(raw_body)
    if encoding == ["gzip"]:
        decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        try:
            raw_body = decoder.decompress(raw_body, MAX_BYTES + 1)
        except zlib.error as error:
            raise ValueError("invalid gzip response") from error
        if len(raw_body) > MAX_BYTES or not decoder.eof or decoder.unused_data:
            raise ValueError("incomplete, oversized or concatenated gzip response")
    return raw_body.decode("utf-8").replace("\r\n", "\n")


def capture_response(path, code):
    headers, raw_body, exposed, unknown = error_response_parts(read_config_bytes(path), code)
    return decode_body(headers, raw_body), exposed, unknown


def inspect(required, cases, defaults):
    seen = set()
    verified = set()
    failures = errors = 0
    for code, response, *template in [*cases, *defaults]:
        try:
            if code not in required or code in seen:
                raise ValueError("unexpected or duplicate status")
            seen.add(code)
            headers, raw_body, exposed, unknown = error_response_parts(read_config_bytes(response), code)
            if exposed:
                failures += 1
                continue
            body = decode_body(headers, raw_body)
            if exposes_server_details(body) or not template:
                failures += 1
                continue
            approved = read_config(template[0]).replace("\r\n", "\n")
            if not unknown and approved and body == approved:
                verified.add(code)
            else:
                errors += 1
        except (OSError, ValueError):
            errors += 1
    errors += len(required - seen)
    if failures:
        verdict = "VULNERABLE"
    elif verified == required and not errors:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, len(required), len(verified), failures, errors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--required", nargs="+", default=["404", "500"])
    parser.add_argument("--case", nargs=3, action="append", default=[], metavar=("CODE", "APPROVED", "RESPONSE"))
    parser.add_argument("--default", nargs=2, action="append", default=[], metavar=("CODE", "RESPONSE"))
    args = parser.parse_args()
    if not all(re.fullmatch(r"[45][0-9]{2}", code) for code in args.required):
        parser.error("expected 4xx or 5xx status codes")
    cases = [(code, response, approved) for code, approved, response in args.case]
    inspect(set(args.required), cases, args.default)
