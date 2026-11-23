"""Đọc HAR 1.2 thành các bản chiếu header ẩn danh, giữ chỉ số dòng gốc."""

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import config_rules
from .json_input import read_json


MAX_HAR_ENTRIES = 256
MAX_HAR_HEADERS = 256
MAX_HAR_FIELD_CHARS = 16_384

_NAME = re.compile(r"[!#$%&'*+.^_~\x60|0-9A-Za-z-]+", re.ASCII)
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_CORS = {"access-control-allow-origin", "access-control-allow-credentials", "vary", "cache-control"}
_BAD_ENTRY = "Mục HAR thiếu yêu cầu hoặc phản hồi hợp lệ"
_BAD_URL = "Mục HAR thiếu URL HTTP(S) hợp lệ"
_BAD_STATUS = "Mục HAR thiếu trạng thái HTTP cuối cùng"
_CACHE = "Phản hồi 304 phụ thuộc nội dung trong bộ nhớ đệm"
_NO_HEADERS = "Mục HAR thiếu danh sách header phản hồi có dữ liệu"
_BAD_HEADER = "Mục HAR có header phản hồi sai định dạng"
_HEADER_LIMIT = "Mục HAR vượt giới hạn số lượng hoặc độ dài header"
_ENTRY_LIMIT = "Mục HAR vượt giới hạn số mục được xét"


@dataclass
class HarResult:
    responses: list[tuple[str, str]]
    omitted: dict[str, int]
    hsts_inapplicable: set[str]


class _SkipEntry(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _hsts_inapplicable(url):
    if not isinstance(url, str) or _CONTROL.search(url) or any(c in url for c in ("\t", " ", "\\")):
        raise _SkipEntry(_BAD_URL)
    # Only pass the authority without user information to the standard library URL parser.
    scheme, separator, remainder = url.partition("://")
    if not separator or scheme.lower() not in {"http", "https"}:
        raise _SkipEntry(_BAD_URL)
    authority = re.split(r"[/?#]", remainder, maxsplit=1)[0].rsplit("@", 1)[-1]
    try:
        parts = urlsplit("//" + authority)
        # Accessing port also checks for non-numeric or out-of-range values.
        _ = parts.port
        host = parts.hostname
    except ValueError:
        raise _SkipEntry(_BAD_URL) from None
    if not host:
        raise _SkipEntry(_BAD_URL)
    if scheme.lower() == "http":
        return True
    try:
        ipaddress.ip_address(host.removesuffix("."))
    except ValueError:
        return False
    return True


def _project_header(name, value):
    # Preserve categories used by the rules, never arbitrary parameters or CSP nonces.
    if name == "content-type":
        mime = value.partition(";")[0].strip(" \t").lower()
        return mime if mime in {"text/html", "application/xhtml+xml"} else "application/octet-stream"
    if name == "x-content-type-options":
        return "nosniff" if value.lower() == "nosniff" else "unrecognized"
    if name == "strict-transport-security":
        finding = config_rules._hsts("", [(1, value)])
        return {"HTTP-003": "max-age=0", "HTTP-004": "max-age=1"}.get(finding.rule_id, "unrecognized")
    if name == "content-security-policy":
        # The current frame-ancestors rule reports either self or none as a single category.
        restricted = config_rules._html_csp("", [(1, value)], False)
        return "frame-ancestors 'self'" if restricted else "policy-redacted"
    if name == "content-security-policy-report-only":
        return "policy-redacted"
    if name == "set-cookie":
        return config_rules.redact_set_cookie(value)
    if name in _CORS:
        return config_rules.redact_cors_value(name, value)
    return None


def _project_entry(entry):
    if not isinstance(entry, dict):
        raise _SkipEntry(_BAD_ENTRY)
    request, response = entry.get("request"), entry.get("response")
    if not isinstance(request, dict) or not isinstance(response, dict):
        raise _SkipEntry(_BAD_ENTRY)
    hsts_inapplicable = _hsts_inapplicable(request.get("url"))
    status = response.get("status")
    if type(status) is not int or not 200 <= status <= 599:
        raise _SkipEntry(_BAD_STATUS)
    if status == 304:
        raise _SkipEntry(_CACHE)
    headers = response.get("headers")
    if not isinstance(headers, list) or not headers:
        raise _SkipEntry(_NO_HEADERS)
    if len(headers) > MAX_HAR_HEADERS:
        raise _SkipEntry(_HEADER_LIMIT)

    # Only the status code is consumed; the HAR's protocol and reason phrase are not copied.
    lines = [f"HTTP/1.1 {status}"]
    for header in headers:
        if not isinstance(header, dict):
            raise _SkipEntry(_BAD_HEADER)
        name, value = header.get("name"), header.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            raise _SkipEntry(_BAD_HEADER)
        if len(name) > 256 or len(value) > MAX_HAR_FIELD_CHARS:
            raise _SkipEntry(_HEADER_LIMIT)
        if _CONTROL.search(value):
            raise _SkipEntry(_BAD_HEADER)
        if name == ":status" and value == str(status):
            lines.append("X-Filtered: 0")
            continue
        if not _NAME.fullmatch(name):
            raise _SkipEntry(_BAD_HEADER)
        name = name.lower()
        redacted = _project_header(name, value.strip(" \t"))
        # One inert line per unselected header preserves the original array index.
        lines.append("X-Filtered: 0" if redacted is None else f"{name}: {redacted}")
    return "\n".join(lines), hsts_inapplicable


def read_har(label: str, content: str) -> HarResult:
    """Ghi nhận lỗi cấu trúc toàn tệp, đếm riêng những mục bị bỏ qua."""
    document = read_json(content)
    log = document.get("log") if isinstance(document, dict) else None
    if not isinstance(log, dict) or log.get("version") != "1.2" or not isinstance(log.get("entries"), list):
        raise ValueError("Cần HAR 1.2 có mảng log.entries.")
    entries = log["entries"]
    responses = []
    omitted = Counter()
    hsts_inapplicable = set()
    for index, entry in enumerate(entries[:MAX_HAR_ENTRIES], 1):
        try:
            block, ignored_hsts = _project_entry(entry)
        except _SkipEntry as exc:
            omitted[exc.reason] += 1
        except ValueError:
            omitted[_BAD_HEADER] += 1
        else:
            entry_label = f"{label}#entry-{index}"
            responses.append((entry_label, block))
            if ignored_hsts:
                hsts_inapplicable.add(entry_label)
    if len(entries) > MAX_HAR_ENTRIES:
        omitted[_ENTRY_LIMIT] = len(entries) - MAX_HAR_ENTRIES
    return HarResult(responses, dict(omitted), hsts_inapplicable)
