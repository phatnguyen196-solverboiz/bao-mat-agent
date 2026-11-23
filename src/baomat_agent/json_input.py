"""Đọc JSON bằng cùng quy tắc cho việc nhận dạng và đánh giá bằng chứng."""

import json


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Khóa JSON trùng nhau.")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("Hằng số ngoài chuẩn JSON.")


def read_json(content: str):
    try:
        return json.loads(content, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ValueError("JSON sai cú pháp, trùng khóa, chứa hằng số ngoài chuẩn hoặc lồng quá sâu.") from None
