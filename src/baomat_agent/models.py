"""Kiểu dữ liệu dùng chung cho các bộ đọc bằng chứng."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    status: str
    severity: str
    title: str
    path: str
    line: int | None
    evidence: str
    impact: str
    conditions: str
