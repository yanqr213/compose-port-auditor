"""YAML loading with a small fallback for simple Compose files."""

from __future__ import annotations

import ast
from typing import Any, Dict, List, Tuple


def load_yaml(text: str) -> Any:
    try:
        import yaml  # type: ignore
    except ImportError:
        return _fallback_load(text)
    return yaml.safe_load(text)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for index, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            return line[:index]
    return line


def _parse_scalar(value: str) -> Any:
    value = value.strip()
    if value == "":
        return ""
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.startswith("[") or value.startswith("{"):
        try:
            return ast.literal_eval(value)
        except (SyntaxError, ValueError):
            return value
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return value


def _container_for_next(lines: List[Tuple[int, str]], index: int) -> Any:
    if index + 1 >= len(lines):
        return {}
    return [] if lines[index + 1][1].startswith("- ") else {}


def _fallback_load(text: str) -> Any:
    lines: List[Tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.lstrip()))

    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Any]] = [(-1, root)]

    for index, (indent, content) in enumerate(lines):
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if content.startswith("- "):
            if not isinstance(parent, list):
                raise ValueError("Fallback YAML parser only supports lists under list keys")
            item_content = content[2:].strip()
            if not item_content:
                item: Any = _container_for_next(lines, index)
                parent.append(item)
                stack.append((indent, item))
            elif ": " in item_content or item_content.endswith(":"):
                key, _, value = item_content.partition(":")
                item = {key.strip(): _parse_scalar(value)}
                parent.append(item)
                stack.append((indent, item))
            else:
                parent.append(_parse_scalar(item_content))
            continue

        key, separator, value = content.partition(":")
        if not separator:
            raise ValueError(f"Invalid YAML line: {content}")
        key = key.strip()
        value = value.strip()
        if value:
            parsed = _parse_scalar(value)
        else:
            parsed = _container_for_next(lines, index)

        if isinstance(parent, dict):
            parent[key] = parsed
        else:
            raise ValueError("Fallback YAML parser cannot assign mapping under scalar list item")
        if isinstance(parsed, (dict, list)):
            stack.append((indent, parsed))

    return root
