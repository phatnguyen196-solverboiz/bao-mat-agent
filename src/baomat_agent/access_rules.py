"""Đọc yêu cầu xác thực trong paths của tài liệu OpenAPI 3.0/3.1."""

import re

from .json_input import read_json
from .models import Finding

METHODS = ("get", "head", "post", "put", "patch", "delete", "options", "trace")


def _supported_scheme(scheme, version):
    if not isinstance(scheme, dict) or "$ref" in scheme:
        return False
    kind = scheme.get("type")
    if kind == "http":
        return isinstance(scheme.get("scheme"), str) and bool(scheme["scheme"].strip())
    if kind == "apiKey":
        return (isinstance(scheme.get("name"), str) and bool(scheme["name"].strip())
                and scheme.get("in") in ("header", "cookie", "query"))
    if kind == "mutualTLS":
        return version.startswith("3.1.")
    if kind == "openIdConnect":
        return isinstance(scheme.get("openIdConnectUrl"), str) and bool(scheme["openIdConnectUrl"].strip())
    if kind == "oauth2":
        fields = {"implicit": ("authorizationUrl",), "password": ("tokenUrl",),
                  "clientCredentials": ("tokenUrl",), "authorizationCode": ("authorizationUrl", "tokenUrl")}
        flows = scheme.get("flows")
        if not isinstance(flows, dict):
            return False
        supported = [(value, fields[key]) for key, value in flows.items() if key in fields]
        return bool(supported) and all(
            isinstance(flow, dict) and isinstance(flow.get("scopes"), dict)
            and all(isinstance(flow.get(key), str) and flow[key].strip() for key in required)
            for flow, required in supported
        )
    return False


def _requirement(requirement, schemes, version):
    if requirement is None:
        return "unknown"
    if not isinstance(requirement, list):
        return "invalid"
    if not requirement:
        return "optional"
    optional = False
    for alternative in requirement:
        if not isinstance(alternative, dict):
            return "invalid"
        optional |= not alternative
        for name, scopes in alternative.items():
            if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
                return "invalid"
            if not _supported_scheme(schemes.get(name), version):
                return "invalid"
    return "optional" if optional else "declared"


DETAILS = {
    "declared": (
        "API-01", "strength", "info", "Đặc tả yêu cầu xác thực",
        "Mọi phương án trong security đều nêu cơ chế xác thực có khai báo tại chỗ.",
        "Nhóm phát triển có thể đối chiếu yêu cầu xác thực của thao tác với middleware.",
        "Bằng chứng thuộc hợp đồng API. Việc thực thi và quyền đối với từng bản ghi còn phụ thuộc ứng dụng.",
    ),
    "optional": (
        "API-02", "review", "info", "Đặc tả cho phép thao tác không cần xác thực",
        "Danh sách security rỗng hoặc có phương án rỗng.",
        "Nếu thao tác dành cho người đã đăng nhập, hợp đồng có thể mô tả quyền rộng hơn thiết kế.",
        "Cần biết đối tượng sử dụng của thao tác và chính sách tại ứng dụng hoặc cổng API. Thao tác công khai có thể có chủ đích.",
    ),
    "unknown": (
        "API-03", "review", "info", "Chưa thấy yêu cầu xác thực trong đặc tả",
        "Cả thao tác lẫn gốc tài liệu đều thiếu khai báo security.",
        "Tài liệu hiện có chưa cho biết ai được phép gọi thao tác.",
        "Máy chủ hoặc cổng API có thể áp dụng chính sách riêng.",
    ),
    "invalid": (
        "API-04", "review", "info", "Chưa xác định được yêu cầu xác thực",
        "Cấu trúc security hoặc cơ chế được tham chiếu chưa đủ để giải nghĩa trong tệp.",
        "Chưa có căn cứ phân loại thao tác là công khai hay cần xác thực.",
        "Bộ đọc chỉ diễn giải cơ chế được định nghĩa trực tiếp trong tài liệu này.",
    ),
}


def analyze_access(path: str, content: str) -> list[Finding]:
    spec = read_json(content)
    if not isinstance(spec, dict) or not re.fullmatch(r"3\.[01]\.\d+", str(spec.get("openapi", ""))):
        raise ValueError("Phiên bản OpenAPI ngoài phạm vi 3.0 và 3.1.")
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("Thiếu đối tượng paths của OpenAPI.")
    components = spec.get("components", {})
    schemes = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
    if not isinstance(schemes, dict):
        schemes = {}
    results = []
    for position, (route, item) in enumerate(paths.items(), 1):
        if route.startswith("x-"):
            continue
        location = f"Mục thứ {position} trong paths"
        if not route.startswith("/") or not isinstance(item, dict) or "$ref" in item:
            results.append(Finding(
                "API-05", "review", "info", "Đường dẫn chưa được phân tích", path, None,
                location + " có tham chiếu hoặc cấu trúc ngoài phạm vi bộ đọc.",
                "Yêu cầu xác thực của đường dẫn này chưa được xác định.",
                "Chỉ thao tác được khai báo trực tiếp trong paths mới được phân tích.",
            ))
            continue
        for method in METHODS:
            if method not in item:
                continue
            operation = item[method]
            key = "invalid"
            origin = ""
            if isinstance(operation, dict):
                policy = operation if "security" in operation else spec
                key = _requirement(policy.get("security"), schemes, spec["openapi"])
                if "security" in policy:
                    if policy["security"] is None:
                        key = "invalid"
                    origin = "Khai báo cấp thao tác. " if policy is operation else "Kế thừa cấp tài liệu. "
            rule, status, level, title, evidence, impact, conditions = DETAILS[key]
            results.append(Finding(rule, status, level, title, path, None,
                                   f"{location}, {method.upper()}. {origin}{evidence}",
                                   impact, conditions))
    return results
