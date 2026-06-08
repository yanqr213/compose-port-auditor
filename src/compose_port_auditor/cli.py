"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .config import default_config_text
from .reports import render_report, should_fail, write_report
from .scanner import scan


RULE_EXPLANATIONS = {
    "CPA001": "Host 端口重复会导致 compose up 失败或服务覆盖预期入口。",
    "CPA002": "0.0.0.0 会把端口绑定到所有网卡；本地开发服务通常应绑定 127.0.0.1。",
    "CPA003": "privileged: true 扩大容器权限，可能绕过隔离边界。",
    "CPA004": "缺少 healthcheck 会让 CI 和编排层难以判断服务是否真正可用。",
    "CPA005": "敏感环境变量或默认凭据形态容易进入日志、README 或镜像层。",
    "CPA006": "危险卷挂载可能允许容器修改宿主机关键文件或 Docker socket。",
    "CPA007": "未 pin 镜像标签会让构建在不同时间得到不同运行环境。",
    "CPA008": "README 与 Compose 端口不一致会误导本地启动和 CI 调试。",
    "CPA009": "网络配置不清会让服务边界难以审计；显式网络更容易维护。",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="compose-port-auditor")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="scan Compose projects")
    scan_parser.add_argument("paths", nargs="*", default=["."], help="Compose files or directories")
    scan_parser.add_argument("--config", help="YAML or JSON config path")
    scan_parser.add_argument("--env-file", action="append", dest="env_files", help="env file to inspect")
    scan_parser.add_argument("--readme", action="append", dest="readme_files", help="README file to compare")
    scan_parser.add_argument("--format", choices=["markdown", "json", "junit"], default="markdown")
    scan_parser.add_argument("--output", help="write report to path; parent directories are created")
    scan_parser.add_argument(
        "--check",
        choices=["warning", "error"],
        default=None,
        help="exit non-zero when findings reach this severity",
    )

    init_parser = subparsers.add_parser("init-config", help="write a starter config")
    init_parser.add_argument("--output", default=".compose-port-auditor.yml")

    explain_parser = subparsers.add_parser("explain", help="explain a rule")
    explain_parser.add_argument("rule_id", nargs="?", help="rule id such as CPA001")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            result = scan(args.paths, args.config, args.env_files, args.readme_files)
            write_report(args.output, render_report(result, args.format))
            if args.check and should_fail(result.findings, args.check):
                return 2
            return 0
        if args.command == "init-config":
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(default_config_text(), encoding="utf-8")
            print(f"Wrote {output}")
            return 0
        if args.command == "explain":
            return _explain(args.rule_id)
    except Exception as exc:
        print(f"compose-port-auditor: {exc}", file=sys.stderr)
        return 1
    parser.print_help()
    return 1


def _explain(rule_id: Optional[str]) -> int:
    if not rule_id:
        for key in sorted(RULE_EXPLANATIONS):
            print(f"{key}: {RULE_EXPLANATIONS[key]}")
        return 0
    key = rule_id.upper()
    if key not in RULE_EXPLANATIONS:
        print(f"Unknown rule: {rule_id}", file=sys.stderr)
        return 1
    print(f"{key}: {RULE_EXPLANATIONS[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
