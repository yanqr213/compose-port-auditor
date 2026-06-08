"""High level scan orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional

from .config import load_config
from .models import ScanResult
from .parser import (
    COMPOSE_NAMES,
    collect_services,
    discover_files,
    extract_readme_ports,
    read_compose,
)
from .rules import run_rules


def scan(
    paths: Iterable[str],
    config_path: Optional[str] = None,
    env_files: Optional[Iterable[str]] = None,
    readme_files: Optional[Iterable[str]] = None,
) -> ScanResult:
    config = load_config(config_path)
    input_paths = [Path(path).resolve() for path in paths] or [Path.cwd()]
    compose_paths = _resolve_compose_paths(input_paths)
    env_paths = _resolve_named_files(env_files, [".env"], input_paths)
    readme_paths = _resolve_named_files(readme_files, ["README.md", "README.rst", "readme.md"], input_paths)

    compose_docs = {path: read_compose(path) for path in compose_paths}
    services = collect_services(compose_docs)
    readme_ports = extract_readme_ports(readme_paths)
    findings = run_rules(services, env_paths, readme_ports, config)
    return ScanResult(
        compose_files=[str(path) for path in compose_paths],
        env_files=[str(path) for path in env_paths],
        readme_files=[str(path) for path in readme_paths],
        findings=findings,
        service_count=len(services),
        metadata={"readme_ports": sorted(readme_ports)},
    )


def _resolve_compose_paths(paths: List[Path]) -> List[Path]:
    resolved: List[Path] = []
    for path in paths:
        if path.is_file():
            resolved.append(path)
        elif path.is_dir():
            resolved.extend(discover_files(path, COMPOSE_NAMES))
    return _dedupe(resolved)


def _resolve_named_files(
    explicit: Optional[Iterable[str]], names: List[str], roots: List[Path]
) -> List[Path]:
    if explicit:
        return _dedupe([Path(path).resolve() for path in explicit if Path(path).exists()])
    found: List[Path] = []
    for root in roots:
        if root.is_file():
            root = root.parent
        if root.is_dir():
            found.extend(discover_files(root, names))
    return _dedupe(found)


def _dedupe(paths: Iterable[Path]) -> List[Path]:
    seen = set()
    unique: List[Path] = []
    for path in paths:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        unique.append(resolved)
    return sorted(unique)
