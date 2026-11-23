"""Thu thập tệp cục bộ, chia việc cho bốn bộ đọc và tổng hợp phạm vi."""

import os
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path

from . import __version__
from .access_rules import analyze_access
from .config_rules import analyze_config, analyze_headers, is_supported_workload, supports_config
from .har_input import read_har
from .json_input import read_json
from .source_rules import analyze_source, supports_source

ROLES = {
    "web_source": ("Mã nguồn và phụ thuộc", analyze_source),
    "web_deployment": ("Cấu hình triển khai", analyze_config),
    "web_http": ("Phản hồi HTTP và trình duyệt", analyze_headers),
    "web_access": ("Xác thực và phân quyền", analyze_access),
}
STATUS = {"weakness": "Điểm yếu", "strength": "Điểm mạnh", "review": "Cần xác minh"}
LEVEL = {"high": "Cao", "medium": "Trung bình", "low": "Thấp", "info": "Thông tin"}
LIMITS = (
    "Kết quả mô tả các tệp và phản hồi được cung cấp. Cấu hình đang chạy có thể khác.",
    "Bộ quy tắc chưa xác minh quyền theo từng bản ghi, luồng nghiệp vụ, tình trạng bản vá hay sự cố xâm nhập.",
    "Số phát hiện bằng 0 chỉ cho biết các quy tắc đã chạy không tạo ra phát hiện.",
)
EXCLUDE_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
                "__pycache__", ".cache", ".next", ".tox", "dist", "build", ".terraform"}
MAX_BYTES = 2 * 1024 * 1024
MAX_HAR_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 25_000
MAX_INPUTS = 2_000


class InputError(ValueError):
    pass


@dataclass
class Inventory:
    groups: dict = field(default_factory=lambda: {role: [] for role in ROLES})
    skipped: dict = field(default_factory=dict)
    captures: list = field(default_factory=list)
    header_pointers: dict[str, str] = field(default_factory=dict)
    hsts_inapplicable: set[str] = field(default_factory=set)
    entries: int = 0
    inputs: int = 0
    bytes_read: int = 0
    entry_limit_reached: bool = False

    def skip(self, reason: str, label: str):
        item = self.skipped.setdefault(reason, {"count": 0, "examples": []})
        item["count"] += 1
        if len(item["examples"]) < 5:
            item["examples"].append(label)


def _link_or_reparse(info) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def local_path(value) -> Path:
    raw = os.fspath(value)
    if "://" in raw or raw.startswith(("//", "\\\\")):
        raise InputError("Đầu vào phải là đường dẫn cục bộ tới bằng chứng đã lưu.")
    path = Path(os.path.abspath(raw))
    try:
        for part in (*reversed(path.parents), path):
            if _link_or_reparse(part.lstat()):
                raise InputError("Đường dẫn đầu vào đi qua liên kết hoặc điểm chuyển hướng.")
    except OSError:
        raise InputError("Không tìm thấy hoặc không đọc được đường dẫn đầu vào.") from None
    return path


def _read(path: Path, inventory: Inventory, size_limit: int = MAX_BYTES) -> str:
    if inventory.inputs >= MAX_INPUTS:
        raise InputError("Đã đạt giới hạn số tệp đầu vào")
    try:
        info = path.lstat()
        if _link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise InputError("Liên kết hoặc tệp đặc biệt")
        if info.st_size > size_limit:
            raise InputError(f"Tệp vượt {size_limit // (1024 * 1024)} MiB")
        budget = MAX_TOTAL_BYTES - inventory.bytes_read
        if info.st_size > budget:
            raise InputError("Tổng đầu vào vượt 32 MiB")
        inventory.inputs += 1
        with path.open("rb") as stream:
            data = stream.read(min(size_limit, budget) + 1)
        if len(data) > size_limit or len(data) > budget:
            raise InputError("Tệp thay đổi và vượt giới hạn đọc")
        inventory.bytes_read += len(data)
        if b"\x00" in data:
            raise InputError("Tệp nhị phân hoặc ngoài UTF-8")
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("Tệp ngoài UTF-8") from None
    except OSError:
        raise InputError("Không đọc được tệp") from None


def _json_role(content):
    try:
        obj = read_json(content)
    except ValueError as exc:
        raise InputError(str(exc)) from None
    if not isinstance(obj, dict):
        return None
    if "openapi" in obj:
        return "web_access"
    if is_supported_workload(obj):
        return "web_deployment"
    return None


def _collect(path, label, inventory):
    source, config = supports_source(label), supports_config(label)
    if not (source or config):
        inventory.skip("Định dạng ngoài bộ quy tắc", label)
        return
    try:
        content = _read(path, inventory)
        role = "web_source" if source else "web_deployment"
        if not source and path.suffix.lower() == ".json" and not path.name.lower().startswith("dockerfile."):
            role = _json_role(content)
        if role:
            inventory.groups[role].append((label, content))
        else:
            inventory.skip("JSON ngoài các loại manifest hỗ trợ", label)
    except InputError as error:
        inventory.skip(str(error), label)


def _walk(root, excluded, inventory):
    def inaccessible(error):
        filename = Path(error.filename) if error.filename else root
        inventory.skip("Không liệt kê được thư mục", filename.relative_to(root).as_posix())

    for directory, folders, names in os.walk(root, onerror=inaccessible, followlinks=False):
        base = Path(directory)
        keep = []
        for name, is_dir in [(n, True) for n in sorted(folders)] + [(n, False) for n in sorted(names)]:
            inventory.entries += 1
            if inventory.entries > MAX_ENTRIES:
                inventory.entry_limit_reached = True
                return
            path = base / name
            label = path.relative_to(root).as_posix()
            if path in excluded:
                continue
            if is_dir and name.lower() in EXCLUDE_DIRS:
                inventory.skip("Thư mục thư viện, bản dựng hoặc bộ nhớ đệm", label)
                continue
            try:
                info = path.lstat()
                if _link_or_reparse(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    inventory.skip("Liên kết hoặc tệp đặc biệt", label)
                elif is_dir:
                    keep.append(name)
                else:
                    _collect(path, label, inventory)
            except OSError:
                inventory.skip("Không đọc được thông tin tệp", label)
        folders[:] = keep


def _evaluate(group, inventory):
    role, items = group
    _, analyze = ROLES[role]
    completed, errors, findings = [], [], []
    for label, content in items:
        try:
            if role == "web_http" and label in inventory.hsts_inapplicable:
                records = analyze_headers(label, content, hsts_applicable=False)
            else:
                records = analyze(label, content)
        except (ValueError, RecursionError) as exc:
            if role == "web_http":
                raise InputError(f"Bản chụp {label} không hợp lệ. Mỗi tệp cần chứa header của đúng một phản hồi.") from None
            # Trình phân tích tự tạo các thông báo ValueError; tránh ghi lỗi thư viện có dữ liệu thô.
            reason = str(exc) if type(exc) is ValueError else "Nội dung vượt phạm vi của bộ phân tích."
            errors.append({"path": label, "reason": reason})
        else:
            completed.append(label)
            for record in records:
                finding = {"agent": role, **asdict(record)}
                if role == "web_http" and label in inventory.header_pointers:
                    pointer = inventory.header_pointers[label]
                    finding["evidence_pointer"] = f"{pointer}/{record.line - 2}" if record.line else pointer
                    finding["line"] = None
                findings.append(finding)
    return role, completed, errors, findings


def read_saved_report(value):
    content = _read(local_path(value), Inventory(), MAX_TOTAL_BYTES)
    return read_json(content)


def _load_har(path, inventory):
    label = f"har/{len(inventory.captures) + 1:02d}/{path.name}"
    try:
        archive = read_har(label, _read(path, inventory, MAX_HAR_BYTES))
    except ValueError as exc:
        raise InputError(f"{label} · {exc}") from None
    available = MAX_INPUTS - len(inventory.groups["web_http"])
    accepted = archive.responses[:available]
    omitted = dict(archive.omitted)
    if len(accepted) < len(archive.responses):
        omitted["Đạt giới hạn tổng số phản hồi"] = len(archive.responses) - len(accepted)
    inventory.captures.append({"path": label, "processed": len(accepted), "omitted": omitted})
    inventory.groups["web_http"].extend(accepted)
    for entry, _ in accepted:
        index = int(entry.rsplit("#entry-", 1)[1]) - 1
        inventory.header_pointers[entry] = f"/log/entries/{index}/response/headers"
        if entry in archive.hsts_inapplicable:
            inventory.hsts_inapplicable.add(entry)


def _collect_browser_inputs(headers, hars, inventory):
    excluded = set()
    for value in headers:
        path = local_path(value)
        if path in excluded:
            continue
        label = f"headers/{len(excluded) + 1:02d}/{path.name}"
        excluded.add(path)
        content = _read(path, inventory)
        inventory.groups["web_http"].append((label, content))
    har_paths = set()
    for value in hars:
        path = local_path(value)
        if path in har_paths:
            continue
        if path in excluded:
            raise InputError("Một tệp được chỉ định đồng thời làm HAR và header văn bản.")
        har_paths.add(path)
        excluded.add(path)
        _load_har(path, inventory)
    return excluded


def scan(target=None, headers=(), hars=()):
    if not target and not headers and not hars:
        raise InputError("Cần thư mục, tệp nguồn hoặc bản chụp qua --headers hay --har.")
    inventory = Inventory()
    excluded = _collect_browser_inputs(headers, hars, inventory)
    scope = "Chỉ các bản chụp HTTP"
    if target:
        root = local_path(target)
        scope = root.name or "Thư mục gốc"
        if root.is_dir():
            _walk(root, excluded, inventory)
        elif root not in excluded:
            _collect(root, root.name, inventory)
    results = []
    coverage = {}
    with ThreadPoolExecutor(max_workers=len(ROLES)) as pool:
        evaluate = partial(_evaluate, inventory=inventory)
        for role, completed, errors, findings in pool.map(evaluate, inventory.groups.items()):
            coverage[role] = {"files": completed, "errors": errors}
            if role == "web_http" and inventory.captures:
                coverage[role]["har"] = inventory.captures
            results.extend(findings)
    results.sort(key=lambda f: (list(STATUS).index(f["status"]), list(LEVEL).index(f["severity"]),
                                f["path"], f["line"] or 0, f["rule_id"]))
    counts = {key: sum(f["status"] == key for f in results) for key in STATUS}
    limitations = list(LIMITS)
    if inventory.captures:
        limitations.append("Bản xuất HAR có thể lược bỏ header và cookie. Số thứ tự entry chỉ định vị phản hồi trong lần ghi đó.")
    return {
        "schema_version": 1, "analyzer_version": __version__, "scope": scope, "summary": counts, "coverage": coverage,
        "skipped": inventory.skipped, "entry_limit_reached": inventory.entry_limit_reached,
        "findings": results, "limitations": limitations,
    }
